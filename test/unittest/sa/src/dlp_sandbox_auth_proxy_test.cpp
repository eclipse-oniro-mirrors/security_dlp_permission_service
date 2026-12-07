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

#include "dlp_sandbox_auth_proxy_test.h"
#include <gtest/gtest.h>
#include "dlp_permission.h"
#include "idlp_sandbox_auth_callback.h"
#include "ipc_object_stub.h"
#include "message_option.h"
#include "message_parcel.h"

using namespace testing::ext;
using namespace OHOS;
using namespace OHOS::Security::DlpPermission;
using namespace std;

namespace {
class MockAuthRemoteObject : public IPCObjectStub {
public:
    MockAuthRemoteObject() : IPCObjectStub(u"mock.sandbox.auth.remote") {}

    int SendRequest(uint32_t code, MessageParcel &data, MessageParcel &reply, MessageOption &option) override
    {
        callCount_++;
        capturedCode_ = code;
        capturedOptionFlags_ = static_cast<int32_t>(option.GetFlags());
        descriptor_ = data.ReadInterfaceToken();
        data.ReadInt32(capturedRequestId_);
        data.ReadInt32(capturedAuthType_);
        data.ReadInt32(capturedResultCode_);
        return sendResult_;
    }

    int32_t callCount_ = 0;
    uint32_t capturedCode_ = 0;
    int32_t capturedOptionFlags_ = 0;
    std::u16string descriptor_;
    int32_t capturedRequestId_ = -1;
    int32_t capturedAuthType_ = -1;
    int32_t capturedResultCode_ = 0;
    int32_t sendResult_ = DLP_OK;
};
}  // namespace

void DlpSandboxAuthProxyTest::SetUpTestCase() {}

void DlpSandboxAuthProxyTest::TearDownTestCase() {}

void DlpSandboxAuthProxyTest::SetUp() {}

void DlpSandboxAuthProxyTest::TearDown() {}

/**
 * @tc.name: SendRequest001
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(DlpSandboxAuthProxyTest, SendRequest001, TestSize.Level0)
{
    sptr<IRemoteObject> nullRemote = nullptr;
    DlpSandboxAuthProxy proxy(nullRemote);
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;

    int32_t ret = proxy.SendRequest(0, data, reply, option);
    EXPECT_EQ(DLP_SERVICE_ERROR_IPC_REQUEST_FAIL, ret);
}

/**
 * @tc.name: SendRequest002
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(DlpSandboxAuthProxyTest, SendRequest002, TestSize.Level0)
{
    sptr<MockAuthRemoteObject> remote = new (std::nothrow) MockAuthRemoteObject();
    ASSERT_NE(remote, nullptr);
    remote->sendResult_ = DLP_SERVICE_ERROR_IPC_REQUEST_FAIL;
    sptr<IRemoteObject> remoteObj = remote;
    DlpSandboxAuthProxy proxy(remoteObj);
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    constexpr uint32_t testCode = 0xabcd;

    int32_t ret = proxy.SendRequest(testCode, data, reply, option);
    EXPECT_EQ(DLP_SERVICE_ERROR_IPC_REQUEST_FAIL, ret);
    EXPECT_EQ(1, remote->callCount_);
    EXPECT_EQ(testCode, remote->capturedCode_);
}

/**
 * @tc.name: OnAuthResult001
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(DlpSandboxAuthProxyTest, OnAuthResult001, TestSize.Level0)
{
    sptr<MockAuthRemoteObject> remote = new (std::nothrow) MockAuthRemoteObject();
    ASSERT_NE(remote, nullptr);
    remote->sendResult_ = DLP_OK;
    sptr<IRemoteObject> remoteObj = remote;
    DlpSandboxAuthProxy proxy(remoteObj);

    proxy.OnAuthResult(321, SandBoxExternalAuthorType::ALLOW_START_ABILITY, DLP_OK);

    EXPECT_EQ(1, remote->callCount_);
    EXPECT_EQ(static_cast<uint32_t>(IDlpSandboxAuthCallback::InterfaceCode::ON_AUTH_RESULT),
        remote->capturedCode_);
    EXPECT_EQ(IDlpSandboxAuthCallback::GetDescriptor(), remote->descriptor_);
    EXPECT_EQ(321, remote->capturedRequestId_);
    EXPECT_EQ(static_cast<int32_t>(SandBoxExternalAuthorType::ALLOW_START_ABILITY), remote->capturedAuthType_);
    EXPECT_EQ(DLP_OK, remote->capturedResultCode_);
    EXPECT_EQ(static_cast<int32_t>(MessageOption::TF_ASYNC), remote->capturedOptionFlags_);
}

/**
 * @tc.name: OnAuthResult002
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(DlpSandboxAuthProxyTest, OnAuthResult002, TestSize.Level0)
{
    sptr<MockAuthRemoteObject> remote = new (std::nothrow) MockAuthRemoteObject();
    ASSERT_NE(remote, nullptr);
    remote->sendResult_ = DLP_SERVICE_ERROR_IPC_REQUEST_FAIL;
    sptr<IRemoteObject> remoteObj = remote;
    DlpSandboxAuthProxy proxy(remoteObj);

    proxy.OnAuthResult(654, SandBoxExternalAuthorType::DENY_START_ABILITY,
        DLP_SERVICE_ERROR_API_ONLY_FOR_SANDBOX_ERROR);

    EXPECT_EQ(1, remote->callCount_);
    EXPECT_EQ(654, remote->capturedRequestId_);
    EXPECT_EQ(static_cast<int32_t>(SandBoxExternalAuthorType::DENY_START_ABILITY), remote->capturedAuthType_);
    EXPECT_EQ(DLP_SERVICE_ERROR_API_ONLY_FOR_SANDBOX_ERROR, remote->capturedResultCode_);
}

/**
 * @tc.name: OnAuthResult003
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(DlpSandboxAuthProxyTest, OnAuthResult003, TestSize.Level1)
{
    sptr<MockAuthRemoteObject> remote = new (std::nothrow) MockAuthRemoteObject();
    ASSERT_NE(remote, nullptr);
    remote->sendResult_ = DLP_OK;
    sptr<IRemoteObject> remoteObj = remote;
    DlpSandboxAuthProxy proxy(remoteObj);

    proxy.OnAuthResult(INT32_MAX, SandBoxExternalAuthorType::DENY_START_ABILITY, -1);

    EXPECT_EQ(1, remote->callCount_);
    EXPECT_EQ(INT32_MAX, remote->capturedRequestId_);
    EXPECT_EQ(-1, remote->capturedResultCode_);
}

/**
 * @tc.name: OnAuthResult004
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(DlpSandboxAuthProxyTest, OnAuthResult004, TestSize.Level1)
{
    sptr<MockAuthRemoteObject> remote = new (std::nothrow) MockAuthRemoteObject();
    ASSERT_NE(remote, nullptr);
    remote->sendResult_ = DLP_OK;
    sptr<IRemoteObject> remoteObj = remote;
    DlpSandboxAuthProxy proxy(remoteObj);

    proxy.OnAuthResult(0, SandBoxExternalAuthorType::ALLOW_START_ABILITY, DLP_OK);

    EXPECT_EQ(1, remote->callCount_);
    EXPECT_EQ(0, remote->capturedRequestId_);
    EXPECT_EQ(static_cast<int32_t>(SandBoxExternalAuthorType::ALLOW_START_ABILITY), remote->capturedAuthType_);
    EXPECT_EQ(DLP_OK, remote->capturedResultCode_);
}

/**
 * @tc.name: SendRequest003
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(DlpSandboxAuthProxyTest, SendRequest003, TestSize.Level1)
{
    sptr<MockAuthRemoteObject> remote = new (std::nothrow) MockAuthRemoteObject();
    ASSERT_NE(remote, nullptr);
    remote->sendResult_ = DLP_OK;
    sptr<IRemoteObject> remoteObj = remote;
    DlpSandboxAuthProxy proxy(remoteObj);
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;

    int32_t ret = proxy.SendRequest(0, data, reply, option);
    EXPECT_EQ(DLP_OK, ret);
    EXPECT_EQ(0u, remote->capturedCode_);

    ret = proxy.SendRequest(UINT32_MAX, data, reply, option);
    EXPECT_EQ(DLP_OK, ret);
    EXPECT_EQ(UINT32_MAX, remote->capturedCode_);
    EXPECT_EQ(2, remote->callCount_);
}
