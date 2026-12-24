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

#include "dlp_service_reporter.h"

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <sys/stat.h>
#include <utility>

#include "accesstoken_kit.h"
#include "hisysevent.h"
#include "ipc_skeleton.h"

#include "dlp_dfx_define.h"
#include "dlp_permission.h"
#include "dlp_permission_log.h"
#include "dlp_stats_line_parser.h"

namespace OHOS {
namespace Security {
namespace DlpPermission {
namespace {
static constexpr OHOS::HiviewDFX::HiLogLabel LABEL = {LOG_CORE, SECURITY_DOMAIN_DLP_PERMISSION,
    "DlpServiceReporter"};

using DlpStatsLineParser::FIELD_SEPARATOR;
using DlpStatsLineParser::CALLER_SEPARATOR;
using DlpStatsLineParser::MAX_STATS_FILE_SIZE;
using DlpStatsLineParser::MAX_INTEGER_DIGITS;
using DlpStatsLineParser::MAX_NAME_LENGTH;
using DlpStatsLineParser::REPORTED_FUNC_NAMES;
using DlpStatsLineParser::IsReportedFuncName;
using DlpStatsLineParser::IsNonNegativeInteger;
using DlpStatsLineParser::ParseStatsLine;

// el1 data directory of the dlp_permission_service, shared with the feature info file
const std::string STATS_DIR = "/data/service/el1/public/dlp_permission_service/";
const std::string STATS_FILE_NAME = "dlp_interface_call_stats.txt";
// prefix of the FUNC_NAME field in the INTERFACE_CALL event, marks the events as reported by the service
const std::string FUNC_NAME_PREFIX = "dlpPermissionSa_";

bool ReadStatsFile(const std::string& path, std::string& content, time_t& modifyTime)
{
    struct stat fileStat = {};
    if (stat(path.c_str(), &fileStat) != 0 || !S_ISREG(fileStat.st_mode) ||
        fileStat.st_size > MAX_STATS_FILE_SIZE) {
        return false;
    }
    std::ifstream file(path, std::ios::binary);
    if (!file.is_open()) {
        return false;
    }
    std::ostringstream buffer;
    buffer << file.rdbuf();
    content = buffer.str();
    modifyTime = fileStat.st_mtime;
    return true;
}

// Write content to path atomically: write to a tmp file first, then rename it over path.
bool WriteStatsFileAtomically(const std::string& path, const std::string& content)
{
    std::error_code errCode;
    std::filesystem::create_directories(std::filesystem::path(path).parent_path(), errCode);
    const std::string tmpPath = path + ".tmp";
    {
        std::ofstream file(tmpPath, std::ios::binary | std::ios::trunc);
        if (!file.is_open()) {
            return false;
        }
        file.write(content.data(), static_cast<std::streamsize>(content.size()));
        file.flush();
        if (!file.good()) {
            file.close();
            remove(tmpPath.c_str());
            return false;
        }
    }
    std::filesystem::rename(tmpPath, path, errCode);
    if (errCode) {
        remove(tmpPath.c_str());
        return false;
    }
    return true;
}
}  // namespace

DlpServiceReporter& DlpServiceReporter::GetInstance()
{
    static DlpServiceReporter instance;
    return instance;
}

DlpServiceReporter::DlpServiceReporter() {}

DlpServiceReporter::~DlpServiceReporter()
{
    {
        std::lock_guard<std::mutex> lock(threadMutex_);
        running_.store(false);
    }
    flushCv_.notify_all();
    if (flushThread_.joinable()) {
        flushThread_.join();
    }
    PersistStats();
}

std::string DlpServiceReporter::GetCallerBundleName()
{
    Security::AccessToken::AccessTokenID tokenId = IPCSkeleton::GetCallingTokenID();
    Security::AccessToken::HapTokenInfo hapTokenInfo;
    // 0 is the success return value of AccessTokenKit::GetHapTokenInfo
    if (Security::AccessToken::AccessTokenKit::GetHapTokenInfo(tokenId, hapTokenInfo) == 0 &&
        !hapTokenInfo.bundleName.empty()) {
        return hapTokenInfo.bundleName;
    }
    return UNKNOWN_CALLER_NAME;
}

void DlpServiceReporter::ReportInterfaceCall(const std::string& funcName, int64_t elapsedMs)
{
    if (!IsReportedFuncName(funcName)) {
        return;
    }
    std::string callerBundleName = GetCallerBundleName();
    bool flushImmediately = false;
    bool needLoad = false;
    {
        std::lock_guard<std::mutex> lock(statMutex_);
        if (!statsLoaded_) {
            statsLoaded_ = true;
            needLoad = true;
        }
    }
    // Load persisted stats outside statMutex_ to avoid blocking other ReportInterfaceCall threads
    if (needLoad) {
        flushImmediately = LoadPersistedStats();
    }
    bool shouldPersist = false;
    {
        std::lock_guard<std::mutex> lock(statMutex_);
        CallStat& stat = pendingStats_[funcName];
        stat.callCount += 1;
        stat.totalExecutionTime += elapsedMs > 0 ? elapsedMs : 0;
        if (stat.callerNames.size() < maxCallerCount) {
            stat.callerNames.insert(callerBundleName);
        }
        int64_t nowMs = std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now().time_since_epoch()).count();
        if (lastPersistTimeMs_ == 0 || nowMs - lastPersistTimeMs_ >= persistDebounceMs) {
            lastPersistTimeMs_ = nowMs;
            shouldPersist = true;
        }
    }
    EnsureFlushThread();
    if (flushImmediately || shouldPersist) {
        RequestWakeup(flushImmediately, shouldPersist);
    }
}

void DlpServiceReporter::RequestWakeup(bool flushNow, bool persistNow)
{
    {
        std::lock_guard<std::mutex> lock(threadMutex_);
        flushNow_ = flushNow_ || flushNow;
        persistNow_ = persistNow_ || persistNow;
    }
    flushCv_.notify_one();
}

void DlpServiceReporter::EnsureFlushThread()
{
    std::lock_guard<std::mutex> lock(threadMutex_);
    if (running_.load()) {
        return;
    }
    running_.store(true);
    flushThread_ = std::thread(&DlpServiceReporter::FlushThread, this);
    DLP_LOG_INFO(LABEL, "interface call statistic flush thread started");
}

void DlpServiceReporter::FlushThread()
{
    auto nextDeadline = std::chrono::steady_clock::now() + std::chrono::seconds(flushIntervalSeconds);
    while (running_.load()) {
        bool doFlush = false;
        bool doPersist = false;
        {
            std::unique_lock<std::mutex> lock(threadMutex_);
            flushCv_.wait_until(lock, nextDeadline, [this]() {
                return !running_.load() || flushNow_ || persistNow_;
            });
            doFlush = flushNow_ || (std::chrono::steady_clock::now() >= nextDeadline);
            doPersist = persistNow_ && !doFlush;
            flushNow_ = false;
            persistNow_ = false;
            if (doFlush) {
                nextDeadline = std::chrono::steady_clock::now() + std::chrono::seconds(flushIntervalSeconds);
            }
        }
        if (!running_.load()) {
            break;
        }
        if (doFlush) {
            FlushStatistics();
        } else if (doPersist) {
            PersistStats();
        }
    }
}

void DlpServiceReporter::FlushStatistics()
{
    std::unordered_map<std::string, CallStat> stats;
    {
        std::lock_guard<std::mutex> lock(statMutex_);
        if (pendingStats_.empty()) {
            return;
        }
        stats.swap(pendingStats_);
    }
    for (const auto& item : stats) {
        std::vector<std::string> callerNames(item.second.callerNames.begin(), item.second.callerNames.end());
        if (callerNames.empty()) {
            callerNames.push_back(UNKNOWN_CALLER_NAME);
        }
        int ret = HiSysEventWrite(HiviewDFX::HiSysEvent::Domain::DLP, EVENT_INTERFACE_CALL,
            HiviewDFX::HiSysEvent::EventType::STATISTIC,
            PARAM_CALLER_NAME, callerNames, PARAM_FUNC_NAME, FUNC_NAME_PREFIX + item.first,
            PARAM_CALL_COUNT, item.second.callCount, PARAM_TOTAL_EXECUTION_TIME, item.second.totalExecutionTime);
        if (ret < 0) {
            DLP_LOG_ERROR(LABEL, "report %{public}s failed, func=%{public}s ret=%{public}d",
                EVENT_INTERFACE_CALL, item.first.c_str(), ret);
            // keep the failed record in the cache for the next flush
            std::lock_guard<std::mutex> lock(statMutex_);
            MergeStat(item.first, item.second);
        }
    }
    PersistStats();
}

void DlpServiceReporter::MergeStat(const std::string& funcName, const CallStat& stat)
{
    CallStat& dst = pendingStats_[funcName];
    dst.callCount += stat.callCount;
    dst.totalExecutionTime += stat.totalExecutionTime;
    for (const auto& name : stat.callerNames) {
        if (dst.callerNames.size() >= maxCallerCount) {
            break;
        }
        dst.callerNames.insert(name);
    }
}

bool DlpServiceReporter::LoadPersistedStats()
{
    std::string content;
    time_t modifyTime = 0;
    if (!ReadStatsFile(STATS_DIR + STATS_FILE_NAME, content, modifyTime)) {
        return false;
    }
    // Parse file content outside statMutex_ to avoid blocking other ReportInterfaceCall threads
    std::vector<std::pair<std::string, CallStat>> parsedData;
    std::istringstream stream(content);
    std::string line;
    while (std::getline(stream, line)) {
        std::string funcName;
        int64_t callCount = 0;
        int64_t totalExecutionTime = 0;
        std::vector<std::string> callerNames;
        if (!ParseStatsLine(line, funcName, callCount, totalExecutionTime, callerNames)) {
            continue;
        }
        CallStat stat;
        stat.callCount = callCount;
        stat.totalExecutionTime = totalExecutionTime;
        for (const auto& name : callerNames) {
            if (stat.callerNames.size() >= maxCallerCount) {
                break;
            }
            stat.callerNames.insert(name);
        }
        parsedData.emplace_back(funcName, std::move(stat));
    }
    bool hasStats = !parsedData.empty();
    {
        std::lock_guard<std::mutex> lock(statMutex_);
        for (const auto& item : parsedData) {
            MergeStat(item.first, item.second);
        }
    }
    // statistics persisted before the previous flush interval are reported at the next wakeup
    return hasStats && difftime(time(nullptr), modifyTime) >= static_cast<double>(flushIntervalSeconds);
}

void DlpServiceReporter::PersistStats()
{
    std::string content;
    StatsMap localStats;
    {
        std::lock_guard<std::mutex> lock(statMutex_);
        if (!statsLoaded_) {
            return;
        }
        // Copy stats inside the lock only, so the costly string concatenation
        // below runs outside statMutex_ and does not block ReportInterfaceCall threads
        localStats = pendingStats_;
    }
    for (const auto& item : localStats) {
        content += item.first;
        content += FIELD_SEPARATOR;
        content += std::to_string(item.second.callCount);
        content += FIELD_SEPARATOR;
        content += std::to_string(item.second.totalExecutionTime);
        content += FIELD_SEPARATOR;
        bool first = true;
        for (const auto& name : item.second.callerNames) {
            if (!first) {
                content += CALLER_SEPARATOR;
            }
            first = false;
            content += name;
        }
        content += '\n';
    }
    if (!WriteStatsFileAtomically(STATS_DIR + STATS_FILE_NAME, content)) {
        static bool hasLogged = false;
        if (!hasLogged) {
            hasLogged = true;
            DLP_LOG_WARN(LABEL, "persist interface call stats to %{public}s failed",
                (STATS_DIR + STATS_FILE_NAME).c_str());
        }
    }
}

DlpServiceCallScope::DlpServiceCallScope(std::string funcName)
    : funcName_(std::move(funcName)), startTime_(std::chrono::steady_clock::now()) {}

DlpServiceCallScope::~DlpServiceCallScope()
{
    int64_t elapsedMs = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now() - startTime_).count();
    DlpServiceReporter::GetInstance().ReportInterfaceCall(funcName_, elapsedMs);
}
}  // namespace DlpPermission
}  // namespace Security
}  // namespace OHOS
