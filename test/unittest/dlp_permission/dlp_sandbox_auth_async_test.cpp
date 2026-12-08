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

#include "dlp_sandbox_auth_async_test.h"
#include <gtest/gtest.h>
#include "dlp_permission.h"
#include "dlp_permission_client.h"
#include "dlp_permission_kit.h"
#include "idlp_sandbox_auth_callback.h"
#include "iremote_stub.h"
#include "want.h"

using namespace testing::ext;
using namespace OHOS;
using namespace OHOS::Security::DlpPermission;
using namespace std;

namespace {
class MockSandboxAuthCallback : public IRemoteStub<IDlpSandboxAuthCallback> {
public:
    void OnAuthResult(int32_t requestId, SandBoxExternalAuthorType authType, int32_t resultCode) override
    {
        callCount_++;
        lastRequestId_ = requestId;
        lastAuthType_ = authType;
        lastResultCode_ = resultCode;
    }

    int32_t callCount_ = 0;
    int32_t lastRequestId_ = -1;
    SandBoxExternalAuthorType lastAuthType_ = SandBoxExternalAuthorType::ALLOW_START_ABILITY;
    int32_t lastResultCode_ = 0;
};
}  // namespace

void DlpSandboxAuthAsyncTest::SetUpTestCase() {}

void DlpSandboxAuthAsyncTest::TearDownTestCase() {}

void DlpSandboxAuthAsyncTest::SetUp() {}

void DlpSandboxAuthAsyncTest::TearDown() {}

/**
 * @tc.name: ClientGetSandboxExternalAuthorizationAsync001
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(DlpSandboxAuthAsyncTest, ClientGetSandboxExternalAuthorizationAsync001, TestSize.Level0)
{
    AAFwk::Want want;
    constexpr int32_t requestId = 1;

    int32_t ret = DlpPermissionClient::GetInstance().GetSandboxExternalAuthorizationAsync(
        0, want, requestId, nullptr);
    EXPECT_EQ(DLP_SERVICE_ERROR_PARCEL_OPERATE_FAIL, ret);
}

/**
 * @tc.name: ClientGetSandboxExternalAuthorizationAsync002
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(DlpSandboxAuthAsyncTest, ClientGetSandboxExternalAuthorizationAsync002, TestSize.Level1)
{
    sptr<MockSandboxAuthCallback> callback = new (std::nothrow) MockSandboxAuthCallback();
    ASSERT_NE(callback, nullptr);
    AAFwk::Want want;
    constexpr int32_t requestId = 42;

    int32_t ret = DlpPermissionClient::GetInstance().GetSandboxExternalAuthorizationAsync(
        0, want, requestId, callback);

    EXPECT_EQ(1, callback->callCount_);
    EXPECT_EQ(requestId, callback->lastRequestId_);
    EXPECT_EQ(SandBoxExternalAuthorType::DENY_START_ABILITY, callback->lastAuthType_);
    EXPECT_EQ(DLP_SERVICE_ERROR_API_ONLY_FOR_SANDBOX_ERROR, ret);
    EXPECT_EQ(DLP_SERVICE_ERROR_API_ONLY_FOR_SANDBOX_ERROR, callback->lastResultCode_);
}

/**
 * @tc.name: ClientGetSandboxExternalAuthorizationAsync003
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(DlpSandboxAuthAsyncTest, ClientGetSandboxExternalAuthorizationAsync003, TestSize.Level1)
{
    sptr<MockSandboxAuthCallback> callback = new (std::nothrow) MockSandboxAuthCallback();
    ASSERT_NE(callback, nullptr);
    AAFwk::Want want;

    int32_t ret = DlpPermissionClient::GetInstance().GetSandboxExternalAuthorizationAsync(
        0, want, INT32_MAX, callback);

    EXPECT_EQ(1, callback->callCount_);
    EXPECT_EQ(INT32_MAX, callback->lastRequestId_);
    EXPECT_EQ(SandBoxExternalAuthorType::DENY_START_ABILITY, callback->lastAuthType_);
    EXPECT_EQ(DLP_SERVICE_ERROR_API_ONLY_FOR_SANDBOX_ERROR, ret);
    EXPECT_EQ(DLP_SERVICE_ERROR_API_ONLY_FOR_SANDBOX_ERROR, callback->lastResultCode_);
}

/**
 * @tc.name: ClientGetSandboxExternalAuthorizationAsync004
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(DlpSandboxAuthAsyncTest, ClientGetSandboxExternalAuthorizationAsync004, TestSize.Level1)
{
    sptr<MockSandboxAuthCallback> callback = new (std::nothrow) MockSandboxAuthCallback();
    ASSERT_NE(callback, nullptr);
    AAFwk::Want want;
    constexpr int32_t requestId = 5;

    int32_t ret = DlpPermissionClient::GetInstance().GetSandboxExternalAuthorizationAsync(
        -1, want, requestId, callback);

    EXPECT_EQ(1, callback->callCount_);
    EXPECT_EQ(requestId, callback->lastRequestId_);
    EXPECT_EQ(SandBoxExternalAuthorType::DENY_START_ABILITY, callback->lastAuthType_);
    EXPECT_EQ(DLP_SERVICE_ERROR_API_ONLY_FOR_SANDBOX_ERROR, ret);
    EXPECT_EQ(DLP_SERVICE_ERROR_API_ONLY_FOR_SANDBOX_ERROR, callback->lastResultCode_);
}

/**
 * @tc.name: KitGetSandboxExternalAuthorizationAsync001
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(DlpSandboxAuthAsyncTest, KitGetSandboxExternalAuthorizationAsync001, TestSize.Level0)
{
    AAFwk::Want want;
    constexpr int32_t requestId = 2;

    int32_t ret = DlpPermissionKit::GetSandboxExternalAuthorizationAsync(0, want, requestId, nullptr);
    EXPECT_EQ(DLP_SERVICE_ERROR_PARCEL_OPERATE_FAIL, ret);
}

/**
 * @tc.name: KitGetSandboxExternalAuthorizationAsync002
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(DlpSandboxAuthAsyncTest, KitGetSandboxExternalAuthorizationAsync002, TestSize.Level1)
{
    sptr<MockSandboxAuthCallback> callback = new (std::nothrow) MockSandboxAuthCallback();
    ASSERT_NE(callback, nullptr);
    AAFwk::Want want;
    constexpr int32_t requestId = 88;

    int32_t ret = DlpPermissionKit::GetSandboxExternalAuthorizationAsync(0, want, requestId, callback);

    EXPECT_EQ(1, callback->callCount_);
    EXPECT_EQ(requestId, callback->lastRequestId_);
    EXPECT_EQ(SandBoxExternalAuthorType::DENY_START_ABILITY, callback->lastAuthType_);
    EXPECT_EQ(DLP_SERVICE_ERROR_API_ONLY_FOR_SANDBOX_ERROR, ret);
    EXPECT_EQ(DLP_SERVICE_ERROR_API_ONLY_FOR_SANDBOX_ERROR, callback->lastResultCode_);
}
