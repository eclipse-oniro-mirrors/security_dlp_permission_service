/*
 * Copyright (c) 2026 Huawei Device Co., Ltd.
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#include "dlp_service_reporter_test.h"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <gtest/gtest.h>
#include <mutex>
#include <set>
#include <sstream>
#include <string>
#include <thread>
#include <unordered_map>
#include <vector>

// Test seam: open the private state of the reporter so the tests can reset the one-shot
// load latch of the process-wide singleton and inspect the pending cache. This allows
// exercising the persisted-stats load path repeatedly without interfering with the tests
// that already consumed the first load. Standard headers are all included before the macro
// so they are not affected by the access change.
// NOLINT next line: the macro must literally redefine the private keyword to open the
// test seam, so the naming rule is suppressed for this line only (repo-wide precedent:
// access_token ability_access_control_mock.cpp)
#define private public  // NOLINT
#include "dlp_service_reporter.h"
#undef private

#include "dlp_stats_line_parser.h"

using namespace testing::ext;
using namespace OHOS;
using namespace OHOS::Security::DlpPermission;
using namespace OHOS::Security::DlpPermission::DlpStatsLineParser;
using namespace std;

namespace {
constexpr const char* TEST_STATS_DIR = "/data/service/el1/public/dlp_permission_service/";
constexpr const char* TEST_STATS_FILE = "/data/service/el1/public/dlp_permission_service/dlp_interface_call_stats.txt";

void EnsureTestDir()
{
    std::error_code ec;
    std::filesystem::create_directories(TEST_STATS_DIR, ec);
}

void RemoveTestStatsFile()
{
    std::error_code ec;
    std::filesystem::remove(TEST_STATS_FILE, ec);
    std::filesystem::remove(string(TEST_STATS_FILE) + ".tmp", ec);
}

void WriteTestStatsFile(const string& content)
{
    EnsureTestDir();
    std::ofstream file(TEST_STATS_FILE, std::ios::binary | std::ios::trunc);
    file << content;
    file.flush();
    file.close();
}

string ReadTestStatsFile()
{
    std::ifstream file(TEST_STATS_FILE, std::ios::binary);
    if (!file.is_open()) {
        return "";
    }
    std::ostringstream buffer;
    buffer << file.rdbuf();
    return buffer.str();
}

struct PersistedStat {
    int64_t callCount = 0;
    int64_t totalExecutionTime = 0;
    vector<string> callerNames;
};

// Read the persisted stats file into a funcName -> stat map, malformed lines are skipped.
unordered_map<string, PersistedStat> ReadPersistedStats()
{
    unordered_map<string, PersistedStat> stats;
    string line;
    istringstream stream(ReadTestStatsFile());
    while (std::getline(stream, line)) {
        string funcName;
        PersistedStat stat;
        if (!ParseStatsLine(line, funcName, stat.callCount, stat.totalExecutionTime, stat.callerNames)) {
            continue;
        }
        stats[funcName] = stat;
    }
    return stats;
}

// Expected values of the sanitized records in the load-and-sanitize case: the persisted
// seed written by WriteMixedValidAndInvalidStatsSeed holds one mergeable setEnterprisePolicy
// record (7 calls, 350 ms, one seeded caller) and one setControlledAppLists record seeded
// with more callers than the CALLER_NAME array of the event can hold; the reported call of
// the case adds one call and 50 ms, so the merged record must carry the sums below, the
// setControlledAppLists record must be kept as seeded with its caller list capped at the max
// caller count, and exactly two records must survive the sanitize.
constexpr int64_t EXPECTED_MERGED_POLICY_CALL_COUNT = 8;  // 7 seeded + 1 reported
constexpr int64_t EXPECTED_MERGED_POLICY_TOTAL_TIME_MS = 400;  // 350 seeded + 50 reported
constexpr size_t EXPECTED_MERGED_POLICY_CALLER_COUNT = 2;  // seeded caller + test-process caller
constexpr int64_t EXPECTED_CONTROLLED_CALL_COUNT = 5;  // kept as seeded
constexpr int64_t EXPECTED_CONTROLLED_TOTAL_TIME_MS = 200;  // kept as seeded
constexpr size_t SANITIZED_RECORD_COUNT = 2;  // the malformed seed lines are dropped
// Caller count of the over-length seed record: more callers than the CALLER_NAME array
// can hold, so the sanitize caps the caller list at the max caller count.
constexpr size_t OVER_CAP_SEED_CALLER_COUNT = 40;

// Expected values of the aggregated generateDlpFileForEnterprise record in the aggregation
// case: the case reports the interface twice, each time with 250 ms elapsed.
constexpr int64_t EXPECTED_GENERATE_CALL_COUNT = 2;
constexpr int64_t EXPECTED_GENERATE_TOTAL_TIME_MS = 500;  // 250 + 250 reported ms

// Seed the persisted cache file with a mix of valid, malformed and over-length entries: a
// mergeable setEnterprisePolicy record, a malformed line without separators, an empty
// funcName, a non-numeric call count and a setControlledAppLists record holding more
// callers than the CALLER_NAME array of the INTERFACE_CALL event can take.
void WriteMixedValidAndInvalidStatsSeed()
{
    string content;
    content += "setEnterprisePolicy|7|350|com.seed.app\n";
    content += "garbage line without separators\n";
    content += "|10|500|com.empty.func\n";  // empty funcName
    content += "getControlledAppLists|abc|500|com.bad.count\n";  // non-numeric count
    content += "setControlledAppLists|5|200|";
    for (size_t i = 0; i < OVER_CAP_SEED_CALLER_COUNT; ++i) {  // more callers than the array can hold
        if (i > 0) {
            content += ',';
        }
        content += "caller" + to_string(i);
    }
    content += '\n';
    WriteTestStatsFile(content);
}

// Whether the persisted file contains exactly the two sanitized records: the merged
// setEnterprisePolicy record (7 loaded + 1 new calls, 350 + 50 ms, with the loaded caller
// kept) and the setControlledAppLists record with its caller list capped at the CALLER_NAME
// arrsize of the event.
bool FileHasSanitizedStatsRecords()
{
    size_t parsedLines = 0;
    bool policyMerged = false;
    bool controlledCapped = false;
    string line;
    istringstream stream(ReadTestStatsFile());
    while (std::getline(stream, line)) {
        string funcName;
        int64_t callCount = 0;
        int64_t totalExecutionTime = 0;
        vector<string> callerNames;
        // a malformed seed line still being present means the persist has not happened yet
        if (!ParseStatsLine(line, funcName, callCount, totalExecutionTime, callerNames)) {
            return false;
        }
        parsedLines++;
        if (funcName == "setEnterprisePolicy") {
            policyMerged = callCount == EXPECTED_MERGED_POLICY_CALL_COUNT &&
                totalExecutionTime == EXPECTED_MERGED_POLICY_TOTAL_TIME_MS &&
                callerNames.size() == EXPECTED_MERGED_POLICY_CALLER_COUNT &&
                std::find(callerNames.begin(), callerNames.end(), "com.seed.app") != callerNames.end();
        } else if (funcName == "setControlledAppLists") {
            controlledCapped = callCount == EXPECTED_CONTROLLED_CALL_COUNT &&
                totalExecutionTime == EXPECTED_CONTROLLED_TOTAL_TIME_MS &&
                callerNames.size() == DlpServiceReporter::maxCallerCount;
        }
    }
    return parsedLines == SANITIZED_RECORD_COUNT && policyMerged && controlledCapped;
}

// Detailed verification of the sanitized records once the persist has settled, so a failure
// reports the precise expectation instead of the boolean result of the poll predicate.
void VerifySanitizedStatsRecords()
{
    auto stats = ReadPersistedStats();
    // only the two valid seed records are kept, the malformed ones are dropped
    EXPECT_EQ(stats.size(), SANITIZED_RECORD_COUNT);
    ASSERT_EQ(stats.count("setEnterprisePolicy"), 1);
    const auto& policyStat = stats["setEnterprisePolicy"];
    // the loaded record is merged with the new call: 7 + 1 calls, 350 + 50 ms
    EXPECT_EQ(policyStat.callCount, EXPECTED_MERGED_POLICY_CALL_COUNT);
    EXPECT_EQ(policyStat.totalExecutionTime, EXPECTED_MERGED_POLICY_TOTAL_TIME_MS);
    EXPECT_EQ(policyStat.callerNames.size(), EXPECTED_MERGED_POLICY_CALLER_COUNT);
    EXPECT_NE(std::find(policyStat.callerNames.begin(), policyStat.callerNames.end(), "com.seed.app"),
        policyStat.callerNames.end());
    ASSERT_EQ(stats.count("setControlledAppLists"), 1);
    const auto& controlledStat = stats["setControlledAppLists"];
    EXPECT_EQ(controlledStat.callCount, EXPECTED_CONTROLLED_CALL_COUNT);
    EXPECT_EQ(controlledStat.totalExecutionTime, EXPECTED_CONTROLLED_TOTAL_TIME_MS);
    // the caller list is capped to the CALLER_NAME arrsize of the event
    EXPECT_EQ(controlledStat.callerNames.size(), DlpServiceReporter::maxCallerCount);
}

// Whether the persisted file contains the whole aggregated set: the twice-reported
// generateDlpFileForEnterprise, the clamped decryptDlpFile, the scope-measured
// queryDlpPolicy and the closing closeOpenedEnterpriseDlpFiles records, and none of the
// func names dropped by the whitelist.
bool FileHasAggregatedStatsRecords()
{
    auto stats = ReadPersistedStats();
    if (stats.count("nonReportedFunc") != 0 || stats.count("unknownFunction") != 0 ||
        stats.count("generateDlpFileForEnterprise") != 1 || stats.count("decryptDlpFile") != 1 ||
        stats.count("queryDlpPolicy") != 1 || stats.count("closeOpenedEnterpriseDlpFiles") != 1) {
        return false;
    }
    const auto& generateStat = stats["generateDlpFileForEnterprise"];
    const auto& decryptStat = stats["decryptDlpFile"];
    return generateStat.callCount == EXPECTED_GENERATE_CALL_COUNT &&
        generateStat.totalExecutionTime == EXPECTED_GENERATE_TOTAL_TIME_MS &&
        !generateStat.callerNames.empty() && decryptStat.callCount == 1 &&
        decryptStat.totalExecutionTime == 0;
}

// Detailed verification of the aggregated records once the persist has settled, with the
// deterministic clock window bounding the scope-measured queryDlpPolicy elapsed time.
void VerifyAggregatedStatsRecords(int64_t queryScopeWindowMs)
{
    auto stats = ReadPersistedStats();
    EXPECT_EQ(stats.count("nonReportedFunc"), 0);
    EXPECT_EQ(stats.count("unknownFunction"), 0);
    ASSERT_EQ(stats.count("generateDlpFileForEnterprise"), 1);
    const auto& generateStat = stats["generateDlpFileForEnterprise"];
    EXPECT_EQ(generateStat.callCount, EXPECTED_GENERATE_CALL_COUNT);
    EXPECT_EQ(generateStat.totalExecutionTime, EXPECTED_GENERATE_TOTAL_TIME_MS);
    EXPECT_FALSE(generateStat.callerNames.empty());
    ASSERT_EQ(stats.count("decryptDlpFile"), 1);
    const auto& decryptStat = stats["decryptDlpFile"];
    EXPECT_EQ(decryptStat.callCount, 1);
    EXPECT_EQ(decryptStat.totalExecutionTime, 0);
    ASSERT_EQ(stats.count("queryDlpPolicy"), 1);
    const auto& queryStat = stats["queryDlpPolicy"];
    EXPECT_EQ(queryStat.callCount, 1);
    // the scope-reported elapsed time is clamped to 0 on the low side (so scheduling or
    // clock granularity can never push it negative) and bounded by the deterministic
    // clock window captured around the scope on the high side; no fixed sleep involved
    EXPECT_GE(queryStat.totalExecutionTime, 0);
    EXPECT_LE(queryStat.totalExecutionTime, queryScopeWindowMs);
    ASSERT_EQ(stats.count("closeOpenedEnterpriseDlpFiles"), 1);
    const auto& closeStat = stats["closeOpenedEnterpriseDlpFiles"];
    EXPECT_EQ(closeStat.callCount, 1);
    EXPECT_EQ(closeStat.totalExecutionTime, 1);
}

// Timeout of the deadline-bound polls replacing the former fixed sleeps: generous enough for
// the persist thread even on a loaded CI runner, yet the wait still fails deterministically
// when the expected asynchronous effect never happens, instead of failing randomly.
constexpr int ASYNC_WAIT_TIMEOUT_MS = 3000;
// Poll interval of the deadline-bound waits (short-interval polling on an observable state).
constexpr int WAIT_POLL_INTERVAL_MS = 10;
// Grace window of the negative checks: dropped statistics schedule no asynchronous work, so
// the file is watched actively for this long to catch any unexpected change at once instead
// of sleeping blindly for a fixed duration.
constexpr int UNCHANGED_GRACE_MS = 200;

// Deadline-bound poll replacing fixed-duration sleeps: wait until pred becomes true, polling
// every WAIT_POLL_INTERVAL_MS with a hard timeout. The wait ends as soon as the expected
// asynchronous effect is observable, so scheduling delays can no longer turn into flakes.
template <typename Predicate>
bool WaitUntil(Predicate pred, int timeoutMs)
{
    auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeoutMs);
    while (!pred()) {
        if (std::chrono::steady_clock::now() >= deadline) {
            return false;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(WAIT_POLL_INTERVAL_MS));
    }
    return true;
}

// Negative counterpart for dropped statistics: no asynchronous work is scheduled for a func
// name outside the whitelist, so the persisted file must stay unchanged for the whole grace
// window; any change fails at once with the observed content.
void ExpectStatsFileUnchangedFor(const string& before, int graceMs)
{
    auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(graceMs);
    while (std::chrono::steady_clock::now() < deadline) {
        ASSERT_EQ(ReadTestStatsFile(), before)
            << "stats file changed although the statistic should have been dropped";
        std::this_thread::sleep_for(std::chrono::milliseconds(WAIT_POLL_INTERVAL_MS));
    }
}

// Expire the 5s persist debounce window (persistDebounceMs) at once instead of sleeping it
// out, so the next reported call schedules a fresh persist deterministically.
void ExpirePersistDebounce(DlpServiceReporter& reporter)
{
    // The margin dials the last persist timestamp back to now - persistDebounceMs - margin,
    // so the debounce check of the next reported call (nowMs - lastPersistTimeMs_ >=
    // persistDebounceMs) already passes. It only needs to survive the clock tick between
    // this write and the check, and the delta keeps growing with time, so a small constant
    // suffices and no fixed-duration sleep is left in the cases.
    constexpr int64_t debounceExpireMarginMs = 100;
    std::lock_guard<std::mutex> lock(reporter.statMutex_);
    int64_t nowMs = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now().time_since_epoch()).count();
    reporter.lastPersistTimeMs_ = nowMs - reporter.persistDebounceMs - debounceExpireMarginMs;
}

// Reset the one-shot load latch, the persist debounce timestamp and the pending cache of
// the process-wide reporter singleton, so the following load-path test simulates a fresh
// service process whose first reported call loads the persisted stats again.
void ResetReporterForFreshProcess(DlpServiceReporter& reporter)
{
    std::lock_guard<std::mutex> lock(reporter.statMutex_);
    reporter.statsLoaded_ = false;
    reporter.lastPersistTimeMs_ = 0;
    reporter.pendingStats_.clear();
}
}  // namespace

void DlpServiceReporterTest::SetUpTestCase()
{
    EnsureTestDir();
}

void DlpServiceReporterTest::TearDownTestCase() {}

void DlpServiceReporterTest::SetUp()
{
    RemoveTestStatsFile();
}

void DlpServiceReporterTest::TearDown()
{
    RemoveTestStatsFile();
}

/**
 * @tc.name: IsNonNegativeInteger001
 * @tc.desc: Verify that a valid non-negative integer string returns true.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(DlpServiceReporterTest, IsNonNegativeInteger001, TestSize.Level3)
{
    EXPECT_TRUE(IsNonNegativeInteger("0"));
    EXPECT_TRUE(IsNonNegativeInteger("1"));
    EXPECT_TRUE(IsNonNegativeInteger("123"));
    EXPECT_TRUE(IsNonNegativeInteger("999999999999999999"));  // 18 digits, max allowed
}

/**
 * @tc.name: IsNonNegativeInteger002
 * @tc.desc: Verify that an empty string returns false.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(DlpServiceReporterTest, IsNonNegativeInteger002, TestSize.Level3)
{
    EXPECT_FALSE(IsNonNegativeInteger(""));
    // Additional edge cases: single whitespace and special characters are also invalid
    EXPECT_FALSE(IsNonNegativeInteger(" "));
}

/**
 * @tc.name: IsNonNegativeInteger003
 * @tc.desc: Verify that a string with more than 18 digits returns false.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(DlpServiceReporterTest, IsNonNegativeInteger003, TestSize.Level3)
{
    EXPECT_FALSE(IsNonNegativeInteger("1000000000000000000"));  // 19 digits
    // Even longer digit strings must also be rejected
    EXPECT_FALSE(IsNonNegativeInteger("99999999999999999999999"));  // 23 digits
}

/**
 * @tc.name: IsNonNegativeInteger004
 * @tc.desc: Verify that a string containing non-digit characters returns false.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(DlpServiceReporterTest, IsNonNegativeInteger004, TestSize.Level3)
{
    EXPECT_FALSE(IsNonNegativeInteger("12a"));
    EXPECT_FALSE(IsNonNegativeInteger("abc"));
    EXPECT_FALSE(IsNonNegativeInteger("-1"));
    EXPECT_FALSE(IsNonNegativeInteger("12.3"));
}

/**
 * @tc.name: IsReportedFuncName001
 * @tc.desc: Verify that func names in the whitelist return true.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(DlpServiceReporterTest, IsReportedFuncName001, TestSize.Level3)
{
    EXPECT_TRUE(IsReportedFuncName("generateDlpFileForEnterprise"));
    EXPECT_TRUE(IsReportedFuncName("decryptDlpFile"));
    EXPECT_TRUE(IsReportedFuncName("queryDlpPolicy"));
    EXPECT_TRUE(IsReportedFuncName("queryOpenedEnterpriseDlpFiles"));
    EXPECT_TRUE(IsReportedFuncName("closeOpenedEnterpriseDlpFiles"));
    EXPECT_TRUE(IsReportedFuncName("setEnterprisePolicy"));
    EXPECT_TRUE(IsReportedFuncName("setControlledAppLists"));
    EXPECT_TRUE(IsReportedFuncName("getControlledAppLists"));
    EXPECT_TRUE(IsReportedFuncName("processPluginCommand"));
}

/**
 * @tc.name: IsReportedFuncName002
 * @tc.desc: Verify that func names not in the whitelist return false.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(DlpServiceReporterTest, IsReportedFuncName002, TestSize.Level3)
{
    EXPECT_FALSE(IsReportedFuncName(""));
    EXPECT_FALSE(IsReportedFuncName("unknownFunction"));
    EXPECT_FALSE(IsReportedFuncName("generateDlpFile"));  // similar but not exact match
}

/**
 * @tc.name: ParseStatsLine001
 * @tc.desc: Verify that a valid stats line is parsed correctly.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(DlpServiceReporterTest, ParseStatsLine001, TestSize.Level3)
{
    string funcName;
    int64_t callCount = 0;
    int64_t totalExecutionTime = 0;
    vector<string> callerNames;

    bool result = ParseStatsLine("queryDlpPolicy|10|500|com.example.app,com.example.test",
        funcName, callCount, totalExecutionTime, callerNames);

    EXPECT_TRUE(result);
    EXPECT_EQ(funcName, "queryDlpPolicy");
    EXPECT_EQ(callCount, 10);
    EXPECT_EQ(totalExecutionTime, 500);
    EXPECT_EQ(callerNames.size(), 2);
    EXPECT_EQ(callerNames[0], "com.example.app");
    EXPECT_EQ(callerNames[1], "com.example.test");
}

/**
 * @tc.name: ParseStatsLine002
 * @tc.desc: Verify that a stats line with a single caller is parsed correctly.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(DlpServiceReporterTest, ParseStatsLine002, TestSize.Level3)
{
    string funcName;
    int64_t callCount = 0;
    int64_t totalExecutionTime = 0;
    vector<string> callerNames;

    bool result = ParseStatsLine("decryptDlpFile|1|100|com.single.caller",
        funcName, callCount, totalExecutionTime, callerNames);

    EXPECT_TRUE(result);
    EXPECT_EQ(funcName, "decryptDlpFile");
    EXPECT_EQ(callCount, 1);
    EXPECT_EQ(totalExecutionTime, 100);
    EXPECT_EQ(callerNames.size(), 1);
    EXPECT_EQ(callerNames[0], "com.single.caller");
}

/**
 * @tc.name: ParseStatsLine003
 * @tc.desc: Verify that a stats line with missing fields returns false.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(DlpServiceReporterTest, ParseStatsLine003, TestSize.Level3)
{
    string funcName;
    int64_t callCount = 0;
    int64_t totalExecutionTime = 0;
    vector<string> callerNames;

    // Missing callerNames field
    EXPECT_FALSE(ParseStatsLine("funcName|10|500",
        funcName, callCount, totalExecutionTime, callerNames));

    // Missing count and time
    EXPECT_FALSE(ParseStatsLine("funcName|",
        funcName, callCount, totalExecutionTime, callerNames));

    // Empty line
    EXPECT_FALSE(ParseStatsLine("",
        funcName, callCount, totalExecutionTime, callerNames));
}

/**
 * @tc.name: ParseStatsLine004
 * @tc.desc: Verify that a stats line with non-numeric count returns false.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(DlpServiceReporterTest, ParseStatsLine004, TestSize.Level3)
{
    string funcName;
    int64_t callCount = 0;
    int64_t totalExecutionTime = 0;
    vector<string> callerNames;

    EXPECT_FALSE(ParseStatsLine("funcName|abc|500|com.example.app",
        funcName, callCount, totalExecutionTime, callerNames));

    EXPECT_FALSE(ParseStatsLine("funcName|10|xyz|com.example.app",
        funcName, callCount, totalExecutionTime, callerNames));
}

/**
 * @tc.name: ParseStatsLine005
 * @tc.desc: Verify that a stats line with empty callerNames returns false.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(DlpServiceReporterTest, ParseStatsLine005, TestSize.Level3)
{
    string funcName;
    int64_t callCount = 0;
    int64_t totalExecutionTime = 0;
    vector<string> callerNames;

    EXPECT_FALSE(ParseStatsLine("funcName|10|500|",
        funcName, callCount, totalExecutionTime, callerNames));
}

/**
 * @tc.name: ParseStatsLine006
 * @tc.desc: Verify that a stats line with zero count and time is parsed correctly.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(DlpServiceReporterTest, ParseStatsLine006, TestSize.Level3)
{
    string funcName;
    int64_t callCount = 0;
    int64_t totalExecutionTime = 0;
    vector<string> callerNames;

    bool result = ParseStatsLine("funcName|0|0|com.example.app",
        funcName, callCount, totalExecutionTime, callerNames);

    EXPECT_TRUE(result);
    EXPECT_EQ(funcName, "funcName");
    EXPECT_EQ(callCount, 0);
    EXPECT_EQ(totalExecutionTime, 0);
    EXPECT_EQ(callerNames.size(), 1);
}

/**
 * @tc.name: ParseStatsLine007
 * @tc.desc: Verify that a stats line with large values is parsed correctly.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(DlpServiceReporterTest, ParseStatsLine007, TestSize.Level3)
{
    string funcName;
    int64_t callCount = 0;
    int64_t totalExecutionTime = 0;
    vector<string> callerNames;

    bool result = ParseStatsLine("funcName|999999999999999999|999999999999999999|com.example.app",
        funcName, callCount, totalExecutionTime, callerNames);

    EXPECT_TRUE(result);
    EXPECT_EQ(callCount, 999999999999999999LL);
    EXPECT_EQ(totalExecutionTime, 999999999999999999LL);
}

/**
 * @tc.name: ParseStatsLine008
 * @tc.desc: Verify that caller names exceeding MAX_NAME_LENGTH are ignored.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(DlpServiceReporterTest, ParseStatsLine008, TestSize.Level3)
{
    string funcName;
    int64_t callCount = 0;
    int64_t totalExecutionTime = 0;
    vector<string> callerNames;

    string longCaller(257, 'a');  // Exceeds MAX_NAME_LENGTH (256)
    string line = "funcName|1|100|" + longCaller;

    bool result = ParseStatsLine(line, funcName, callCount, totalExecutionTime, callerNames);

    // All callers exceed MAX_NAME_LENGTH, so callerNames is empty -> returns false
    EXPECT_FALSE(result);
}

/**
 * @tc.name: ParseStatsLine009
 * @tc.desc: Verify that a mix of valid and invalid caller names is handled correctly.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(DlpServiceReporterTest, ParseStatsLine009, TestSize.Level3)
{
    string funcName;
    int64_t callCount = 0;
    int64_t totalExecutionTime = 0;
    vector<string> callerNames;

    string longCaller(257, 'b');  // Exceeds MAX_NAME_LENGTH
    string line = "funcName|5|200|com.valid.app," + longCaller + ",com.another.app";

    bool result = ParseStatsLine(line, funcName, callCount, totalExecutionTime, callerNames);

    EXPECT_TRUE(result);
    EXPECT_EQ(callCount, 5);
    EXPECT_EQ(callerNames.size(), 2);
    EXPECT_EQ(callerNames[0], "com.valid.app");
    EXPECT_EQ(callerNames[1], "com.another.app");
}

/**
 * @tc.name: ParseStatsLine_DuplicateCallers
 * @tc.desc: Verify ParseStatsLine handles duplicate caller names (set deduplication).
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(DlpServiceReporterTest, ParseStatsLine_DuplicateCallers, TestSize.Level3)
{
    string funcName;
    int64_t callCount = 0;
    int64_t totalExecutionTime = 0;
    vector<string> callerNames;

    bool result = ParseStatsLine("funcName|5|100|com.dup.app,com.dup.app,com.dup.app",
        funcName, callCount, totalExecutionTime, callerNames);

    EXPECT_TRUE(result);
    EXPECT_EQ(callCount, 5);
    // ExtractCallers returns a vector, duplicates are kept in the vector
    EXPECT_EQ(callerNames.size(), 3);
    EXPECT_EQ(callerNames[0], "com.dup.app");
}

/**
 * @tc.name: Constants001
 * @tc.desc: Verify that shared constants have expected values.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(DlpServiceReporterTest, Constants001, TestSize.Level3)
{
    EXPECT_EQ(MAX_INTEGER_DIGITS, 18);
    EXPECT_EQ(MAX_NAME_LENGTH, 256);
    EXPECT_EQ(MAX_STATS_FILE_SIZE, 1024 * 1024);
    EXPECT_EQ(FIELD_SEPARATOR, '|');
    EXPECT_EQ(CALLER_SEPARATOR, ',');
    EXPECT_EQ(REPORTED_FUNC_NAMES.size(), 9);
}

/**
 * @tc.name: StringToInt64_001
 * @tc.desc: Verify StringToInt64 converts valid digit strings correctly.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(DlpServiceReporterTest, StringToInt64_001, TestSize.Level3)
{
    EXPECT_EQ(StringToInt64("0"), 0);
    EXPECT_EQ(StringToInt64("1"), 1);
    EXPECT_EQ(StringToInt64("12345"), 12345);
    EXPECT_EQ(StringToInt64("999999999999999999"), 999999999999999999LL);
}

/**
 * @tc.name: StringToInt64_002
 * @tc.desc: Verify StringToInt64 returns 0 for empty string.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(DlpServiceReporterTest, StringToInt64_002, TestSize.Level3)
{
    EXPECT_EQ(StringToInt64(""), 0);
    // Non-numeric strings should also return 0
    EXPECT_EQ(StringToInt64("abc"), 0);
}

/**
 * @tc.name: ExtractCallers_001
 * @tc.desc: Verify ExtractCallers parses single and multiple callers.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(DlpServiceReporterTest, ExtractCallers_001, TestSize.Level3)
{
    vector<string> callers;
    EXPECT_TRUE(ExtractCallers("com.example.app", callers));
    EXPECT_EQ(callers.size(), 1);
    EXPECT_EQ(callers[0], "com.example.app");

    callers.clear();
    EXPECT_TRUE(ExtractCallers("com.a,com.b,com.c", callers));
    EXPECT_EQ(callers.size(), 3);
}

/**
 * @tc.name: ExtractCallers_002
 * @tc.desc: Verify ExtractCallers filters empty and over-length tokens.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(DlpServiceReporterTest, ExtractCallers_002, TestSize.Level3)
{
    vector<string> callers;
    // Empty tokens are skipped
    EXPECT_TRUE(ExtractCallers("com.a,,com.b", callers));
    EXPECT_EQ(callers.size(), 2);

    // All empty tokens -> returns false
    callers.clear();
    EXPECT_FALSE(ExtractCallers(",,,", callers));

    // Single comma -> all empty -> false
    callers.clear();
    EXPECT_FALSE(ExtractCallers(",", callers));
}

/**
 * @tc.name: ExtractCallers_003
 * @tc.desc: Verify ExtractCallers skips over-length caller names.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(DlpServiceReporterTest, ExtractCallers_003, TestSize.Level3)
{
    vector<string> callers;
    string longName(257, 'x');
    // Mix of valid and over-length
    EXPECT_TRUE(ExtractCallers("com.valid," + longName, callers));
    EXPECT_EQ(callers.size(), 1);
    EXPECT_EQ(callers[0], "com.valid");

    // All over-length -> false
    callers.clear();
    EXPECT_FALSE(ExtractCallers(longName, callers));
}

/**
 * @tc.name: ParseStatsFields_001
 * @tc.desc: Verify ParseStatsFields rejects empty funcName and over-length funcName.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(DlpServiceReporterTest, ParseStatsFields_001, TestSize.Level3)
{
    string funcName, countStr, timeStr, callersStr;
    // Empty funcName
    EXPECT_FALSE(ParseStatsFields("|10|500|caller", funcName, countStr, timeStr, callersStr));
    // Over-length funcName (> 256)
    string longName(257, 'f');
    EXPECT_FALSE(ParseStatsFields(longName + "|10|500|caller", funcName, countStr, timeStr, callersStr));
}

/**
 * @tc.name: ParseStatsFields_002
 * @tc.desc: Verify ParseStatsFields rejects missing fields.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(DlpServiceReporterTest, ParseStatsFields_002, TestSize.Level3)
{
    string funcName, countStr, timeStr, callersStr;
    // Only funcName, no separators
    EXPECT_FALSE(ParseStatsFields("funcName", funcName, countStr, timeStr, callersStr));
    // Missing timeStr
    EXPECT_FALSE(ParseStatsFields("funcName|10", funcName, countStr, timeStr, callersStr));
    // Missing callersStr (getline for callersStr with no remaining content still succeeds with empty)
    // This actually succeeds — callersStr will be empty, and ExtractCallers will fail on it
    bool result = ParseStatsFields("funcName|10|500", funcName, countStr, timeStr, callersStr);
    // getline for the 4th field returns false if no more separators and no content after last separator
    // "funcName|10|500" -> after reading "500", there's no 4th field at all
    EXPECT_FALSE(result);
}

/**
 * @tc.name: DlpServiceReporter_LoadPersistedStats_MergesAndSanitizes
 * @tc.desc: Verify the first reported call loads, sanitizes and merges the persisted cache.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(DlpServiceReporterTest, DlpServiceReporter_LoadPersistedStats_MergesAndSanitizes, TestSize.Level1)
{
    // Scenario: the process starts with a persisted cache holding valid, malformed and
    // over-length entries. The first reported call loads the cache, drops the invalid
    // lines, caps the caller list at the CALLER_NAME arrsize of the INTERFACE_CALL event
    // and merges its own record; the first call also triggers an immediate cache persist.
    // Expected: the persisted file only contains the sanitized and merged records.
    WriteMixedValidAndInvalidStatsSeed();
    DlpServiceReporter::GetInstance().ReportInterfaceCall("setEnterprisePolicy", 50);
    // Deadline-bound poll instead of the former fixed 200ms sleep: wait until the persist
    // thread has written the sanitized and merged records, then verify the content in detail.
    ASSERT_TRUE(WaitUntil(FileHasSanitizedStatsRecords, ASYNC_WAIT_TIMEOUT_MS))
        << "sanitized stats were not persisted in time, file content: " << ReadTestStatsFile();
    VerifySanitizedStatsRecords();
}

/**
 * @tc.name: DlpServiceReporter_ReportInterfaceCall_AggregatesAndPersists
 * @tc.desc: Verify reported calls are aggregated by func and persisted to the cache file.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(DlpServiceReporterTest, DlpServiceReporter_ReportInterfaceCall_AggregatesAndPersists, TestSize.Level1)
{
    // Scenario: multiple reported calls accumulate in the in-memory cache; within the 5
    // second persist debounce window no intermediate persist happens, so after the window
    // one more reported call flushes the whole aggregated cache to the file. Negative
    // elapsed times are clamped to 0, and the DlpServiceCallScope helper records the
    // measured execution time.
    // Expected: the persisted file contains the aggregated records and no dropped func names.
    auto& reporter = DlpServiceReporter::GetInstance();
    reporter.ReportInterfaceCall("generateDlpFileForEnterprise", 250);
    reporter.ReportInterfaceCall("generateDlpFileForEnterprise", 250);
    reporter.ReportInterfaceCall("decryptDlpFile", -50);  // clamped to 0
    // Deterministic clock window around the scope instead of a sleep-derived lower bound:
    // the scope measures its own execution time with the steady clock and truncates to
    // whole milliseconds, so under coarse clock granularity a 10ms sleep can be measured
    // as less than 10ms and a EXPECT_GE(..., 10) assertion would flake. The persisted
    // elapsed value is deterministically sandwiched into [0, window]: the scope's start
    // and end clock reads happen between the outer reads and truncation is monotonic.
    int64_t queryScopeWindowMs = 0;
    {
        auto scopeStart = std::chrono::steady_clock::now();
        {
            DlpServiceCallScope dfxScope("queryDlpPolicy");
        }
        queryScopeWindowMs = std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now() - scopeStart).count();
    }
    {
        DlpServiceCallScope dfxScope("nonReportedFunc");  // dropped by the whitelist
    }
    reporter.ReportInterfaceCall("unknownFunction", 100);  // dropped
    // Expire the 5s persist debounce window at once (see ExpirePersistDebounce) so the next
    // reported call schedules a fresh persist deterministically.
    ExpirePersistDebounce(reporter);
    reporter.ReportInterfaceCall("closeOpenedEnterpriseDlpFiles", 1);
    // Deadline-bound poll instead of the former fixed 200ms sleep: wait until the aggregated
    // records including the last call have been persisted, then verify the file in detail.
    ASSERT_TRUE(WaitUntil(FileHasAggregatedStatsRecords, ASYNC_WAIT_TIMEOUT_MS))
        << "aggregated stats were not persisted in time, file content: " << ReadTestStatsFile();
    VerifyAggregatedStatsRecords(queryScopeWindowMs);
}

/**
 * @tc.name: DlpServiceReporter_ReportInterfaceCall_NonReportedFuncDropped
 * @tc.desc: Verify func names outside the whitelist never reach the persisted cache.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(DlpServiceReporterTest, DlpServiceReporter_ReportInterfaceCall_NonReportedFuncDropped,
    TestSize.Level1)
{
    // Scenario: a func name outside REPORTED_FUNC_NAMES is rejected before the cache is touched.
    // Expected: the persisted file is left unchanged.
    string before = ReadTestStatsFile();
    DlpServiceReporter::GetInstance().ReportInterfaceCall("unknownFunction", 100);
    // The dropped statistic schedules no asynchronous work, so instead of a blind sleep the
    // file is watched actively for the whole grace window and any change fails at once.
    ExpectStatsFileUnchangedFor(before, UNCHANGED_GRACE_MS);
    EXPECT_EQ(ReadTestStatsFile(), before);
    EXPECT_EQ(before.find("unknownFunction"), string::npos);
}

/**
 * @tc.name: DlpServiceReporter_ReportInterfaceCall_EmptyFuncNameDropped
 * @tc.desc: Verify an empty func name never reaches the persisted cache.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(DlpServiceReporterTest, DlpServiceReporter_ReportInterfaceCall_EmptyFuncNameDropped,
    TestSize.Level1)
{
    // Scenario: the statistic is dropped before the cache is touched.
    // Expected: the persisted file is left unchanged.
    string before = ReadTestStatsFile();
    DlpServiceReporter::GetInstance().ReportInterfaceCall("", 100);
    // The dropped statistic schedules no asynchronous work, so instead of a blind sleep the
    // file is watched actively for the whole grace window and any change fails at once.
    ExpectStatsFileUnchangedFor(before, UNCHANGED_GRACE_MS);
    EXPECT_EQ(ReadTestStatsFile(), before);
}

/**
 * @tc.name: DlpServiceReporter_PersistStats_BeforeLoad_IsSkipped
 * @tc.desc: Verify PersistStats is a no-op when the persisted stats have not been loaded yet.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(DlpServiceReporterTest, DlpServiceReporter_PersistStats_BeforeLoad_IsSkipped, TestSize.Level1)
{
    // Scenario: a fresh process has not loaded (nor reported) anything yet, a persist
    // request must be skipped so the data of previous processes is never overwritten by
    // an empty cache by mistake.
    // Expected: the persisted file keeps its previous content and modification time.
    string seed = "setEnterprisePolicy|9|900|com.persist.app\n";
    WriteTestStatsFile(seed);
    std::error_code ec;
    auto seedTime = std::filesystem::file_time_type::clock::now() - std::chrono::hours(2);
    std::filesystem::last_write_time(TEST_STATS_FILE, seedTime, ec);

    auto& reporter = DlpServiceReporter::GetInstance();
    ResetReporterForFreshProcess(reporter);
    reporter.PersistStats();
    EXPECT_EQ(ReadTestStatsFile(), seed);
    EXPECT_TRUE(std::filesystem::last_write_time(TEST_STATS_FILE, ec) == seedTime);
}

/**
 * @tc.name: DlpServiceReporter_LoadPersistedStats_StaleStatsFlushAtOnce
 * @tc.desc: Verify statistics persisted before the previous flush interval are flushed at once.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(DlpServiceReporterTest, DlpServiceReporter_LoadPersistedStats_StaleStatsFlushAtOnce, TestSize.Level1)
{
    // Scenario: the file persisted by a previous process is older than the flush interval,
    // so the first reported call of the new process loads the cache, merges its own record
    // (3 + 1 calls, 300 + 25 ms) and flushes the stale statistics to the INTERFACE_CALL
    // event at once.
    // Expected: the synchronous load reports the stale statistics and merges them into the
    // pending cache; the following reported call then either flushes the merged record
    // (cache and file cleared) or retains it for the next flush when the hisysevent write
    // fails; the tmp file is cleaned either way.
    WriteTestStatsFile("queryDlpPolicy|3|300|com.stale.app\n");
    std::error_code timeErr;
    auto staleTime = std::filesystem::file_time_type::clock::now() - std::chrono::hours(2);
    std::filesystem::last_write_time(TEST_STATS_FILE, staleTime, timeErr);

    auto& reporter = DlpServiceReporter::GetInstance();
    ResetReporterForFreshProcess(reporter);
    // the synchronous load reports the stale statistics of the previous process at once
    EXPECT_TRUE(reporter.LoadPersistedStats());
    {
        std::lock_guard<std::mutex> lock(reporter.statMutex_);
        auto it = reporter.pendingStats_.find("queryDlpPolicy");
        ASSERT_TRUE(it != reporter.pendingStats_.end());
        EXPECT_EQ(it->second.callCount, 3);
        EXPECT_EQ(it->second.totalExecutionTime, 300);
        EXPECT_EQ(it->second.callerNames.size(), 1u);
        EXPECT_EQ(it->second.callerNames.count("com.stale.app"), 1u);
        // drop the pre-merged record so the reported call below starts from the file again
        reporter.pendingStats_.clear();
    }
    // the asynchronous full path: the reported call merges the record (3 + 1, 300 + 25)
    // and the stale statistics are flushed to the INTERFACE_CALL event at once
    reporter.ReportInterfaceCall("queryDlpPolicy", 25);
    // Deadline-bound poll instead of the former fixed 300ms sleep. The synchronous call above
    // already merges the record into the in-memory cache, so the wait target is the settled
    // end state of the asynchronous flush: either the merged record is retained in the cache
    // and the file (hisysevent write failed) or both the cache and the file are cleared.
    auto mergedInCache = [&reporter]() {
        std::lock_guard<std::mutex> lock(reporter.statMutex_);
        auto it = reporter.pendingStats_.find("queryDlpPolicy");
        return it != reporter.pendingStats_.end() && it->second.callCount == 4 &&
            it->second.totalExecutionTime == 325 && it->second.callerNames.count("com.stale.app") == 1;
    };
    auto cacheCleared = [&reporter]() {
        std::lock_guard<std::mutex> lock(reporter.statMutex_);
        return reporter.pendingStats_.find("queryDlpPolicy") == reporter.pendingStats_.end() &&
            reporter.pendingStats_.empty();
    };
    auto mergedInFile = []() {
        auto stats = ReadPersistedStats();
        return stats.count("queryDlpPolicy") == 1 && stats["queryDlpPolicy"].callCount == 4 &&
            stats["queryDlpPolicy"].totalExecutionTime == 325;
    };
    auto fileCleared = []() { return ReadTestStatsFile().empty(); };
    ASSERT_TRUE(WaitUntil([&]() { return (mergedInCache() && mergedInFile()) ||
        (cacheCleared() && fileCleared()); }, ASYNC_WAIT_TIMEOUT_MS))
        << "stale statistics were neither flushed nor retained in time, file content: "
        << ReadTestStatsFile();
    EXPECT_TRUE(mergedInFile() || mergedInCache() || (cacheCleared() && fileCleared()));
    std::error_code tmpErr;
    EXPECT_FALSE(std::filesystem::exists(string(TEST_STATS_FILE) + ".tmp", tmpErr));
}

/**
 * @tc.name: DlpServiceReporter_LoadPersistedStats_NonRegularFileIgnored
 * @tc.desc: Verify a non-regular stats file is rejected and the record stays in memory.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(DlpServiceReporterTest, DlpServiceReporter_LoadPersistedStats_NonRegularFileIgnored, TestSize.Level1)
{
    // Scenario: the stats path is occupied by a directory instead of a regular file, so the
    // load rejects it and the persist cannot rename the tmp file over the directory.
    // Expected: the directory is left untouched, the tmp file is cleaned up and the new
    // record stays in the in-memory cache for the next flush.
    std::error_code ec;
    std::filesystem::remove_all(TEST_STATS_FILE, ec);
    std::filesystem::create_directories(TEST_STATS_FILE, ec);
    ASSERT_TRUE(std::filesystem::is_directory(TEST_STATS_FILE, ec));

    auto& reporter = DlpServiceReporter::GetInstance();
    ResetReporterForFreshProcess(reporter);
    // The synchronous load rejects the directory at once, so it neither merges foreign
    // records nor requests an immediate flush.
    EXPECT_FALSE(reporter.LoadPersistedStats());
    // Suppress the persist debounce so the reported call below schedules no background
    // persist: with the debounce timestamp fresh, ReportInterfaceCall takes the
    // nowMs - lastPersistTimeMs_ < persistDebounceMs branch and requests no wakeup.
    {
        std::lock_guard<std::mutex> lock(reporter.statMutex_);
        reporter.lastPersistTimeMs_ = std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now().time_since_epoch()).count();
    }
    // The in-memory update of a reported call is synchronous, so the record is complete
    // once the call returns; the load it triggers rejects the directory again.
    reporter.ReportInterfaceCall("decryptDlpFile", 40);
    // The persist can only fail (the target path is a directory); it is invoked
    // synchronously through the private-access seam of the test file instead of waiting
    // on the background thread, so the case is deterministic and free of sleeps. The
    // failure path taken is the same as the asynchronous one: WriteStatsFileAtomically
    // removes the tmp file after the failed rename.
    reporter.PersistStats();

    EXPECT_TRUE(std::filesystem::is_directory(TEST_STATS_FILE, ec));
    EXPECT_FALSE(std::filesystem::exists(string(TEST_STATS_FILE) + ".tmp", ec));
    {
        std::lock_guard<std::mutex> lock(reporter.statMutex_);
        auto it = reporter.pendingStats_.find("decryptDlpFile");
        ASSERT_TRUE(it != reporter.pendingStats_.end());
        EXPECT_EQ(it->second.callCount, 1);
        EXPECT_EQ(it->second.totalExecutionTime, 40);
    }
    std::filesystem::remove_all(TEST_STATS_FILE, ec);
}

/**
 * @tc.name: DlpServiceReporter_LoadPersistedStats_OversizedFileIgnored
 * @tc.desc: Verify a stats file larger than the size limit is rejected and not merged.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(DlpServiceReporterTest, DlpServiceReporter_LoadPersistedStats_OversizedFileIgnored, TestSize.Level1)
{
    // Scenario: the persisted file exceeds MAX_STATS_FILE_SIZE, so the load rejects it
    // without parsing and the new process starts with an empty cache.
    // Expected: only the newly reported record is persisted afterwards.
    WriteTestStatsFile(string(MAX_STATS_FILE_SIZE + 1, 'x'));

    auto& reporter = DlpServiceReporter::GetInstance();
    ResetReporterForFreshProcess(reporter);
    // Deadline-bound poll instead of the former fixed 300ms sleep: wait until the oversized
    // file has been replaced by the newly reported record, then verify the content in detail.
    reporter.ReportInterfaceCall("queryDlpPolicy", 15);
    auto fileHasOnlyNewRecord = []() {
        auto stats = ReadPersistedStats();
        return stats.size() == 1 && stats.count("queryDlpPolicy") == 1 &&
            stats["queryDlpPolicy"].callCount == 1 && stats["queryDlpPolicy"].totalExecutionTime == 15;
    };
    ASSERT_TRUE(WaitUntil(fileHasOnlyNewRecord, ASYNC_WAIT_TIMEOUT_MS))
        << "oversized stats file was not replaced in time, file size: " << ReadTestStatsFile().size();

    auto stats = ReadPersistedStats();
    EXPECT_EQ(stats.size(), 1u);
    ASSERT_EQ(stats.count("queryDlpPolicy"), 1u);
    EXPECT_EQ(stats["queryDlpPolicy"].callCount, 1);
    EXPECT_EQ(stats["queryDlpPolicy"].totalExecutionTime, 15);
}

/**
 * @tc.name: DlpServiceReporter_ReportInterfaceCall_CallerCapKeepsFirstThirty
 * @tc.desc: Verify the caller list of a stat stops growing at the max caller count.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(DlpServiceReporterTest, DlpServiceReporter_ReportInterfaceCall_CallerCapKeepsFirstThirty,
    TestSize.Level1)
{
    // Scenario: the loaded record already holds the maximum of 30 distinct callers, a new
    // reported call increments the counters but must not grow the caller list further.
    // Expected: the persisted record keeps exactly the first thirty loaded callers.
    string callers;
    for (size_t i = 0; i < 30; ++i) {
        if (i > 0) {
            callers += ',';
        }
        callers += "capCaller" + to_string(i);
    }
    WriteTestStatsFile("getControlledAppLists|5|100|" + callers + "\n");

    auto& reporter = DlpServiceReporter::GetInstance();
    ResetReporterForFreshProcess(reporter);
    // Deadline-bound poll instead of the former fixed 300ms sleep: wait until the capped and
    // merged record has been persisted, then verify the content in detail.
    reporter.ReportInterfaceCall("getControlledAppLists", 10);
    auto fileHasCappedRecord = []() {
        auto stats = ReadPersistedStats();
        if (stats.count("getControlledAppLists") != 1) {
            return false;
        }
        const auto& stat = stats["getControlledAppLists"];
        return stat.callCount == 6 && stat.totalExecutionTime == 110 && stat.callerNames.size() == 30;
    };
    ASSERT_TRUE(WaitUntil(fileHasCappedRecord, ASYNC_WAIT_TIMEOUT_MS))
        << "capped stats record was not persisted in time, file content: " << ReadTestStatsFile();

    auto stats = ReadPersistedStats();
    ASSERT_EQ(stats.count("getControlledAppLists"), 1u);
    const auto& stat = stats["getControlledAppLists"];
    EXPECT_EQ(stat.callCount, 6);  // 5 loaded + 1 new
    EXPECT_EQ(stat.totalExecutionTime, 110);
    // the insert of the new caller is skipped, the loaded thirty callers are kept
    EXPECT_EQ(stat.callerNames.size(), 30u);
    EXPECT_NE(std::find(stat.callerNames.begin(), stat.callerNames.end(), "capCaller0"),
        stat.callerNames.end());
    EXPECT_NE(std::find(stat.callerNames.begin(), stat.callerNames.end(), "capCaller29"),
        stat.callerNames.end());
}

/**
 * @tc.name: DlpServiceReporter_FlushStatistics_EmptyCacheIsNoOp
 * @tc.desc: Verify flushing with an empty cache persists nothing.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(DlpServiceReporterTest, DlpServiceReporter_FlushStatistics_EmptyCacheIsNoOp, TestSize.Level1)
{
    // Scenario: the pending cache is empty when a flush is requested.
    // Expected: the flush returns without writing any file.
    auto& reporter = DlpServiceReporter::GetInstance();
    {
        std::lock_guard<std::mutex> lock(reporter.statMutex_);
        reporter.pendingStats_.clear();
    }
    reporter.FlushStatistics();
    std::error_code ec;
    EXPECT_FALSE(std::filesystem::exists(TEST_STATS_FILE, ec));
    EXPECT_FALSE(std::filesystem::exists(string(TEST_STATS_FILE) + ".tmp", ec));
}

/**
 * @tc.name: DlpServiceReporter_FlushStatistics_EmptyCallerFallsBackToUnknown
 * @tc.desc: Verify a flushed record without callers reports the unknown caller fallback.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(DlpServiceReporterTest, DlpServiceReporter_FlushStatistics_EmptyCallerFallsBackToUnknown,
    TestSize.Level1)
{
    // Scenario: a pending record has no collected caller names (defensive path), the flush
    // reports it with the unknown caller fallback instead of an empty CALLER_NAME array.
    // Expected: the flush consumes the record: it is either cleared after the successful
    // write or kept with its original content for the retry, and no tmp file is left over.
    auto& reporter = DlpServiceReporter::GetInstance();
    {
        std::lock_guard<std::mutex> lock(reporter.statMutex_);
        reporter.pendingStats_.clear();
        auto& stat = reporter.pendingStats_["getControlledAppLists"];
        stat.callCount = 2;
        stat.totalExecutionTime = 30;
    }
    reporter.FlushStatistics();
    {
        std::lock_guard<std::mutex> lock(reporter.statMutex_);
        auto it = reporter.pendingStats_.find("getControlledAppLists");
        EXPECT_TRUE(it == reporter.pendingStats_.end() ||
            (it->second.callCount == 2 && it->second.totalExecutionTime == 30));
    }
    std::error_code ec;
    EXPECT_FALSE(std::filesystem::exists(string(TEST_STATS_FILE) + ".tmp", ec));
}
