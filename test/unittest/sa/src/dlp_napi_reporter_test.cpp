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

#include "dlp_napi_reporter_test.h"

#include <cstdint>
#include <gtest/gtest.h>

#include "dlp_dfx_define.h"
#include "dlp_permission.h"
// Test seam: open the private state of the reporter and the RAII helper so the tests can
// verify the exact members that drive the report/skip decision. Standard headers are all
// included before the macro so they are not affected by the access change.
// Note: the report itself goes to HiSysEvent and is not observable from the test side
// (product code must not carry test hooks), so the cases assert the state that drives the
// report/skip decision instead of the emitted reports.
// NOLINT next line: the macro must literally redefine the private keyword to open the
// test seam, so the naming rule is suppressed for this line only (repo-wide precedent:
// access_token ability_access_control_mock.cpp)
#define private public  // NOLINT
#include "dlp_napi_reporter.h"
#undef private

using namespace testing::ext;
using namespace OHOS;
using namespace OHOS::Security::DlpPermission;

void DlpNapiReporterTest::SetUpTestCase() {}

void DlpNapiReporterTest::TearDownTestCase() {}

void DlpNapiReporterTest::SetUp() {}

void DlpNapiReporterTest::TearDown() {}

/**
 * @tc.name: DlpNapiReporter_ReportInterfaceFault_EmptyFuncName
 * @tc.desc: Verify ReportInterfaceFault returns early without crash when funcName is empty.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(DlpNapiReporterTest, DlpNapiReporter_ReportInterfaceFault_EmptyFuncName, TestSize.Level1)
{
    // Scenario: funcName is an empty string, the INTERFACE_FAULT event is skipped before
    // the caller identity is even resolved.
    // Expected: no crash, the empty funcName is dropped by the early return of
    // ReportInterfaceFault (the emitted reports are not observable from the test side), and
    // the singleton still resolves the caller identity with the fallback values used when
    // the caller is not a hap: bundle "unknown", account -1.
    auto& reporter = DlpNapiReporter::GetInstance();
    reporter.ReportInterfaceFault("", DLP_SERVICE_ERROR_VALUE_INVALID, "test fault info");
    const auto& caller = reporter.GetCallerInfo();
    EXPECT_EQ(caller.bundleName, UNKNOWN_CALLER_NAME);
    EXPECT_EQ(caller.osAccountId, -1);
}

/**
 * @tc.name: DlpNapiReporter_ReportInterfaceFault_ValidFuncName
 * @tc.desc: Verify ReportInterfaceFault does not crash with a valid funcName.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(DlpNapiReporterTest, DlpNapiReporter_ReportInterfaceFault_ValidFuncName, TestSize.Level1)
{
    // Scenario: a valid funcName triggers the immediate INTERFACE_FAULT report, the
    // HiSysEventWrite call is best effort in the test context.
    // Expected: no crash regardless of the HiSysEventWrite result, the caller identity is
    // resolved once, cached statically and reused (same object address on every access),
    // the singleton keeps serving the same instance.
    auto& reporter = DlpNapiReporter::GetInstance();
    const auto& callerBefore = reporter.GetCallerInfo();
    reporter.ReportInterfaceFault("generateDlpFileForEnterprise", DLP_SERVICE_ERROR_VALUE_INVALID,
        "test fault info");
    reporter.ReportInterfaceFault("decryptDlpFile", DLP_OK, "");
    const auto& caller = reporter.GetCallerInfo();
    EXPECT_EQ(caller.bundleName, UNKNOWN_CALLER_NAME);
    EXPECT_EQ(caller.osAccountId, -1);
    // the caller info is resolved once and cached statically, later accesses reuse it
    EXPECT_EQ(&caller, &callerBefore);
    EXPECT_EQ(&DlpNapiReporter::GetInstance(), &reporter);
}

/**
 * @tc.name: DlpNapiReporter_ReportInterfaceFault_MultipleErrors
 * @tc.desc: Verify ReportInterfaceFault handles various error codes without crash.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(DlpNapiReporterTest, DlpNapiReporter_ReportInterfaceFault_MultipleErrors, TestSize.Level1)
{
    // Scenario: several fault reports with different error codes and fault infos.
    // Expected: no crash for any of them, the singleton stays valid and keeps serving the
    // same cached caller identity after every fault report.
    auto& reporter = DlpNapiReporter::GetInstance();
    reporter.ReportInterfaceFault("queryDlpPolicy", DLP_SERVICE_ERROR_SERVICE_NOT_EXIST, "service missing");
    reporter.ReportInterfaceFault("setEnterprisePolicy", DLP_SERVICE_ERROR_VALUE_INVALID, "invalid value");
    reporter.ReportInterfaceFault("closeOpenedEnterpriseDlpFiles", -1, "generic error");
    // the singleton instance stays consistent after several fault reports
    EXPECT_EQ(&DlpNapiReporter::GetInstance(), &reporter);
    const auto& caller = reporter.GetCallerInfo();
    EXPECT_EQ(caller.bundleName, UNKNOWN_CALLER_NAME);
    EXPECT_EQ(caller.osAccountId, -1);
}

/**
 * @tc.name: DlpNapiCallScope_NoFault_NoReport
 * @tc.desc: Verify the scope destructor skips the fault report when SetFault was not called.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(DlpNapiReporterTest, DlpNapiCallScope_NoFault_NoReport, TestSize.Level1)
{
    // Scenario: the scope is created and destroyed without SetFault, the default error code
    // is DLP_OK so the destructor skips ReportInterfaceFault.
    // Expected: the members that drive the destructor decision keep their defaults, so the
    // destructor takes the skip branch (errCode_ == DLP_OK); the report outcome itself is
    // not observable from the test side, the skip decision is asserted via the members.
    {
        DlpNapiCallScope dfxScope("generateDlpFileForEnterprise");
        EXPECT_EQ(dfxScope.funcName_, "generateDlpFileForEnterprise");
        EXPECT_EQ(dfxScope.errCode_, DLP_OK);
        EXPECT_TRUE(dfxScope.faultInfo_.empty());
    }
}

/**
 * @tc.name: DlpNapiCallScope_WithFault_ReportsOnDestruction
 * @tc.desc: Verify the scope destructor reports the fault when SetFault was called.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(DlpNapiReporterTest, DlpNapiCallScope_WithFault_ReportsOnDestruction, TestSize.Level1)
{
    // Scenario: SetFault records a non-zero error code, the destructor reports the fault event.
    // Expected: SetFault stores the error code and fault info, the non-default error code makes
    // the destructor take the report branch and forward the recorded state to
    // DlpNapiReporter::ReportInterfaceFault (best effort, no crash); the emitted report is not
    // observable from the test side, the report decision is asserted via the members.
    {
        DlpNapiCallScope dfxScope("decryptDlpFile");
        dfxScope.SetFault(DLP_SERVICE_ERROR_VALUE_INVALID, "decryption failed");
        EXPECT_EQ(dfxScope.funcName_, "decryptDlpFile");
        EXPECT_EQ(dfxScope.errCode_, DLP_SERVICE_ERROR_VALUE_INVALID);
        EXPECT_EQ(dfxScope.faultInfo_, "decryption failed");
    }
}

/**
 * @tc.name: DlpNapiCallScope_SetFault_Overwrite
 * @tc.desc: Verify SetFault can be called multiple times and the last call wins.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(DlpNapiReporterTest, DlpNapiCallScope_SetFault_Overwrite, TestSize.Level1)
{
    // Scenario: SetFault is called twice before destruction, the last fault is reported.
    // Expected: the second call overwrites the first error code and fault info, so the state
    // forwarded by the destructor on the report branch carries the last values (not observable
    // from the test side, asserted via the members), no crash.
    {
        DlpNapiCallScope dfxScope("queryDlpPolicy");
        dfxScope.SetFault(DLP_SERVICE_ERROR_VALUE_INVALID, "first error");
        EXPECT_EQ(dfxScope.errCode_, DLP_SERVICE_ERROR_VALUE_INVALID);
        EXPECT_EQ(dfxScope.faultInfo_, "first error");
        dfxScope.SetFault(DLP_SERVICE_ERROR_SERVICE_NOT_EXIST, "second error");
        EXPECT_EQ(dfxScope.errCode_, DLP_SERVICE_ERROR_SERVICE_NOT_EXIST);
        EXPECT_EQ(dfxScope.faultInfo_, "second error");
    }
}

/**
 * @tc.name: DlpNapiCallScope_EmptyFuncName
 * @tc.desc: Verify the scope handles an empty funcName without crash.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(DlpNapiReporterTest, DlpNapiCallScope_EmptyFuncName, TestSize.Level1)
{
    // Scenario: the fault is set with an empty funcName, the destructor still forwards the
    // fault to DlpNapiReporter::ReportInterfaceFault.
    // Expected: the scope records the fault state, the destructor takes the report branch,
    // and the empty funcName is dropped by the early return of ReportInterfaceFault without
    // crash (the drop itself is not observable from the test side, the forwarded state is
    // asserted via the members).
    {
        DlpNapiCallScope dfxScope("");
        dfxScope.SetFault(DLP_SERVICE_ERROR_VALUE_INVALID, "empty func name");
        EXPECT_TRUE(dfxScope.funcName_.empty());
        EXPECT_EQ(dfxScope.errCode_, DLP_SERVICE_ERROR_VALUE_INVALID);
        EXPECT_EQ(dfxScope.faultInfo_, "empty func name");
    }
}
