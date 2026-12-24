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

#include "napi_dfx_call_scope_test.h"

#include <chrono>
#include <gtest/gtest.h>

// Test seam: open the private state of the scope so the tests can verify the measured data
// that the destructor forwards to DlpPermissionClient. Standard headers are all included
// before the macro so they are not affected by the access change.
// Note: the forwarding goes to the dlp_permission_service process and is best effort (the
// statistic is dropped when the service is not running), so the forwarding outcome is not
// observable from the test side (product code must not carry test hooks); the cases assert
// the scope state that drives the forwarding instead.
// NOLINT next line: the macro must literally redefine the private keyword to open the
// test seam, so the naming rule is suppressed for this line only (repo-wide precedent:
// access_token ability_access_control_mock.cpp)
#define private public  // NOLINT
#include "napi_dfx_call_scope.h"
#undef private

using namespace testing::ext;
using namespace OHOS;
using namespace OHOS::Security::DlpPermission;

void NapiDfxCallScopeTest::SetUpTestCase() {}

void NapiDfxCallScopeTest::TearDownTestCase() {}

void NapiDfxCallScopeTest::SetUp() {}

void NapiDfxCallScopeTest::TearDown() {}

/**
 * @tc.name: NapiDfxCallScope_NormalDestruction
 * @tc.desc: Verify the scope forwards the interface call statistic without crash on destruction.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(NapiDfxCallScopeTest, NapiDfxCallScope_NormalDestruction, TestSize.Level1)
{
    // Scenario: the scope wraps the reported async work and forwards one INTERFACE_CALL
    // statistic to the dlp_permission_service process on destruction.
    // Expected: the scope captures the func name and a start time inside the construction
    // window (so the measured elapsed time covers the guarded work), the destruction is a
    // best-effort forward without crash.
    const auto beforeConstruction = std::chrono::steady_clock::now();
    {
        NapiDfxCallScope dfxScope("generateDlpFileForEnterprise");
        const auto afterConstruction = std::chrono::steady_clock::now();
        EXPECT_EQ(dfxScope.funcName_, "generateDlpFileForEnterprise");
        EXPECT_GE(dfxScope.startTime_, beforeConstruction);
        EXPECT_LE(dfxScope.startTime_, afterConstruction);
    }
}

/**
 * @tc.name: NapiDfxCallScope_ImmediateDestruction
 * @tc.desc: Verify the scope handles near-zero elapsed time without crash.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(NapiDfxCallScopeTest, NapiDfxCallScope_ImmediateDestruction, TestSize.Level1)
{
    // Scenario: the scope is destroyed immediately after construction, the elapsed time is
    // close to zero.
    // Expected: the scope still captures the func name and a start time inside the
    // construction window, the immediate destruction forwards the near-zero elapsed time
    // without crash.
    const auto beforeConstruction = std::chrono::steady_clock::now();
    {
        NapiDfxCallScope dfxScope("decryptDlpFile");
        const auto afterConstruction = std::chrono::steady_clock::now();
        EXPECT_EQ(dfxScope.funcName_, "decryptDlpFile");
        EXPECT_GE(dfxScope.startTime_, beforeConstruction);
        EXPECT_LE(dfxScope.startTime_, afterConstruction);
    }
}

/**
 * @tc.name: NapiDfxCallScope_EmptyFuncName
 * @tc.desc: Verify the scope handles an empty funcName without crash.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(NapiDfxCallScopeTest, NapiDfxCallScope_EmptyFuncName, TestSize.Level1)
{
    // Scenario: the statistic is forwarded with an empty funcName, the empty name is rejected
    // later on the client/service side, the scope itself does not filter it.
    // Expected: the scope captures the empty func name as given and a start time inside the
    // construction window, the destruction forwards it without crash; the later rejection is
    // not observable from the test side.
    const auto beforeConstruction = std::chrono::steady_clock::now();
    {
        NapiDfxCallScope dfxScope("");
        const auto afterConstruction = std::chrono::steady_clock::now();
        EXPECT_TRUE(dfxScope.funcName_.empty());
        EXPECT_GE(dfxScope.startTime_, beforeConstruction);
        EXPECT_LE(dfxScope.startTime_, afterConstruction);
    }
}

/**
 * @tc.name: NapiDfxCallScope_NonReportedFuncName
 * @tc.desc: Verify the scope handles a func name outside the report whitelist without crash.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(NapiDfxCallScopeTest, NapiDfxCallScope_NonReportedFuncName, TestSize.Level1)
{
    // Scenario: the statistic is forwarded with a func name outside the whitelist, the
    // whitelist is enforced by the dlp_permission_service when it is running.
    // Expected: the scope keeps the given func name and a start time inside the construction
    // window, the destruction forwards the statistic without crash; the caller process is not
    // affected by the later whitelist rejection on the service side (not observable here).
    const auto beforeConstruction = std::chrono::steady_clock::now();
    {
        NapiDfxCallScope dfxScope("nonReportedFunc");
        const auto afterConstruction = std::chrono::steady_clock::now();
        EXPECT_EQ(dfxScope.funcName_, "nonReportedFunc");
        EXPECT_GE(dfxScope.startTime_, beforeConstruction);
        EXPECT_LE(dfxScope.startTime_, afterConstruction);
    }
}

/**
 * @tc.name: NapiDfxCallScope_MultipleScopes
 * @tc.desc: Verify multiple scopes can coexist and destruct without crash.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(NapiDfxCallScopeTest, NapiDfxCallScope_MultipleScopes, TestSize.Level1)
{
    // Scenario: overlapping scopes measure their own async work independently.
    // Expected: each scope captures its own func name and the inner scope starts no earlier
    // than the outer one (construction order), both destruct in reverse order without crash,
    // each forwarding its own best-effort statistic.
    const auto beforeOuter = std::chrono::steady_clock::now();
    {
        NapiDfxCallScope dfxScopeOuter("generateDlpFileForEnterprise");
        const auto afterOuter = std::chrono::steady_clock::now();
        {
            NapiDfxCallScope dfxScopeInner("queryDlpPolicy");
            EXPECT_EQ(dfxScopeInner.funcName_, "queryDlpPolicy");
            EXPECT_GE(dfxScopeInner.startTime_, afterOuter);
        }
        EXPECT_EQ(dfxScopeOuter.funcName_, "generateDlpFileForEnterprise");
        EXPECT_GE(dfxScopeOuter.startTime_, beforeOuter);
        EXPECT_LE(dfxScopeOuter.startTime_, afterOuter);
    }
}
