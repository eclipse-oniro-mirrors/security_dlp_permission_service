/*
 * Copyright (c) 2025 Huawei Device Co., Ltd.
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

#include "dlp_sandbox_auth_callback_stub_test.h"
#include <atomic>
#include <map>
#include <mutex>
#include <thread>
#include <utility>
#include <vector>
#include <gtest/gtest.h>
#include "dlp_permission.h"
#include "message_option.h"
#include "message_parcel.h"

using namespace testing::ext;
using namespace OHOS;
using namespace OHOS::Security::DlpPermission;
using namespace std;

namespace {
constexpr int32_t INVALID_AUTH_TYPE_VALUE = 99;

class TestSandboxAuthCallbackStub : public DlpSandboxAuthCallbackStub {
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
    SandBoxExternalAuthorType lastAuthType_ = SandBoxExternalAuthorType::DENY_START_ABILITY;
    int32_t lastResultCode_ = 0;
};

class ConcurrentSandboxAuthCallbackStub : public DlpSandboxAuthCallbackStub {
public:
    void OnAuthResult(int32_t requestId, SandBoxExternalAuthorType authType, int32_t resultCode) override
    {
        std::lock_guard<std::mutex> lock(mutex_);
        results_[requestId] = std::make_pair(authType, resultCode);
        callCount_.fetch_add(1);
    }

    std::mutex mutex_;
    std::map<int32_t, std::pair<SandBoxExternalAuthorType, int32_t>> results_;
    std::atomic<int32_t> callCount_{0};
};
}  // namespace

void DlpSandboxAuthCallbackStubTest::SetUpTestCase() {}

void DlpSandboxAuthCallbackStubTest::TearDownTestCase() {}

void DlpSandboxAuthCallbackStubTest::SetUp() {}

void DlpSandboxAuthCallbackStubTest::TearDown() {}

/**
 * @tc.name: OnRemoteRequest001
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(DlpSandboxAuthCallbackStubTest, OnRemoteRequest001, TestSize.Level0)
{
    sptr<TestSandboxAuthCallbackStub> stub = new (std::nothrow) TestSandboxAuthCallbackStub();
    ASSERT_NE(stub, nullptr);
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;

    int32_t ret = stub->OnRemoteRequest(
        static_cast<uint32_t>(IDlpSandboxAuthCallback::InterfaceCode::ON_AUTH_RESULT), data, reply, option);
    EXPECT_EQ(DLP_SERVICE_ERROR_IPC_REQUEST_FAIL, ret);
    EXPECT_EQ(0, stub->callCount_);
}

/**
 * @tc.name: OnRemoteRequest002
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(DlpSandboxAuthCallbackStubTest, OnRemoteRequest002, TestSize.Level0)
{
    sptr<TestSandboxAuthCallbackStub> stub = new (std::nothrow) TestSandboxAuthCallbackStub();
    ASSERT_NE(stub, nullptr);
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    ASSERT_TRUE(data.WriteInterfaceToken(DlpSandboxAuthCallbackStub::GetDescriptor()));

    int32_t ret = stub->OnRemoteRequest(
        static_cast<uint32_t>(IDlpSandboxAuthCallback::InterfaceCode::ON_AUTH_RESULT), data, reply, option);
    EXPECT_EQ(DLP_SERVICE_ERROR_PARCEL_OPERATE_FAIL, ret);
    EXPECT_EQ(0, stub->callCount_);
}

/**
 * @tc.name: OnRemoteRequest003
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(DlpSandboxAuthCallbackStubTest, OnRemoteRequest003, TestSize.Level0)
{
    sptr<TestSandboxAuthCallbackStub> stub = new (std::nothrow) TestSandboxAuthCallbackStub();
    ASSERT_NE(stub, nullptr);
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    ASSERT_TRUE(data.WriteInterfaceToken(DlpSandboxAuthCallbackStub::GetDescriptor()));
    ASSERT_TRUE(data.WriteInt32(7));

    int32_t ret = stub->OnRemoteRequest(
        static_cast<uint32_t>(IDlpSandboxAuthCallback::InterfaceCode::ON_AUTH_RESULT), data, reply, option);
    EXPECT_EQ(DLP_SERVICE_ERROR_PARCEL_OPERATE_FAIL, ret);
    EXPECT_EQ(0, stub->callCount_);
}

/**
 * @tc.name: OnRemoteRequest004
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(DlpSandboxAuthCallbackStubTest, OnRemoteRequest004, TestSize.Level0)
{
    sptr<TestSandboxAuthCallbackStub> stub = new (std::nothrow) TestSandboxAuthCallbackStub();
    ASSERT_NE(stub, nullptr);
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    ASSERT_TRUE(data.WriteInterfaceToken(DlpSandboxAuthCallbackStub::GetDescriptor()));
    ASSERT_TRUE(data.WriteInt32(7));
    ASSERT_TRUE(data.WriteInt32(static_cast<int32_t>(SandBoxExternalAuthorType::ALLOW_START_ABILITY)));

    int32_t ret = stub->OnRemoteRequest(
        static_cast<uint32_t>(IDlpSandboxAuthCallback::InterfaceCode::ON_AUTH_RESULT), data, reply, option);
    EXPECT_EQ(DLP_SERVICE_ERROR_PARCEL_OPERATE_FAIL, ret);
    EXPECT_EQ(0, stub->callCount_);
}

/**
 * @tc.name: OnRemoteRequest005
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(DlpSandboxAuthCallbackStubTest, OnRemoteRequest005, TestSize.Level0)
{
    sptr<TestSandboxAuthCallbackStub> stub = new (std::nothrow) TestSandboxAuthCallbackStub();
    ASSERT_NE(stub, nullptr);
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    ASSERT_TRUE(data.WriteInterfaceToken(DlpSandboxAuthCallbackStub::GetDescriptor()));
    ASSERT_TRUE(data.WriteInt32(123));
    ASSERT_TRUE(data.WriteInt32(static_cast<int32_t>(SandBoxExternalAuthorType::ALLOW_START_ABILITY)));
    ASSERT_TRUE(data.WriteInt32(DLP_OK));

    int32_t ret = stub->OnRemoteRequest(
        static_cast<uint32_t>(IDlpSandboxAuthCallback::InterfaceCode::ON_AUTH_RESULT), data, reply, option);
    EXPECT_EQ(DLP_OK, ret);
    EXPECT_EQ(1, stub->callCount_);
    EXPECT_EQ(123, stub->lastRequestId_);
    EXPECT_EQ(SandBoxExternalAuthorType::ALLOW_START_ABILITY, stub->lastAuthType_);
    EXPECT_EQ(DLP_OK, stub->lastResultCode_);
}

/**
 * @tc.name: OnRemoteRequest006
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(DlpSandboxAuthCallbackStubTest, OnRemoteRequest006, TestSize.Level0)
{
    sptr<TestSandboxAuthCallbackStub> stub = new (std::nothrow) TestSandboxAuthCallbackStub();
    ASSERT_NE(stub, nullptr);
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    ASSERT_TRUE(data.WriteInterfaceToken(DlpSandboxAuthCallbackStub::GetDescriptor()));
    ASSERT_TRUE(data.WriteInt32(456));
    ASSERT_TRUE(data.WriteInt32(static_cast<int32_t>(SandBoxExternalAuthorType::DENY_START_ABILITY)));
    ASSERT_TRUE(data.WriteInt32(DLP_SERVICE_ERROR_API_ONLY_FOR_SANDBOX_ERROR));

    int32_t ret = stub->OnRemoteRequest(
        static_cast<uint32_t>(IDlpSandboxAuthCallback::InterfaceCode::ON_AUTH_RESULT), data, reply, option);
    EXPECT_EQ(DLP_OK, ret);
    EXPECT_EQ(1, stub->callCount_);
    EXPECT_EQ(456, stub->lastRequestId_);
    EXPECT_EQ(SandBoxExternalAuthorType::DENY_START_ABILITY, stub->lastAuthType_);
    EXPECT_EQ(DLP_SERVICE_ERROR_API_ONLY_FOR_SANDBOX_ERROR, stub->lastResultCode_);
}

/**
 * @tc.name: OnRemoteRequest007
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(DlpSandboxAuthCallbackStubTest, OnRemoteRequest007, TestSize.Level0)
{
    sptr<TestSandboxAuthCallbackStub> stub = new (std::nothrow) TestSandboxAuthCallbackStub();
    ASSERT_NE(stub, nullptr);
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    ASSERT_TRUE(data.WriteInterfaceToken(DlpSandboxAuthCallbackStub::GetDescriptor()));
    ASSERT_TRUE(data.WriteInt32(789));
    ASSERT_TRUE(data.WriteInt32(INVALID_AUTH_TYPE_VALUE));
    ASSERT_TRUE(data.WriteInt32(DLP_OK));

    int32_t ret = stub->OnRemoteRequest(
        static_cast<uint32_t>(IDlpSandboxAuthCallback::InterfaceCode::ON_AUTH_RESULT), data, reply, option);
    EXPECT_EQ(DLP_OK, ret);
    EXPECT_EQ(1, stub->callCount_);
    EXPECT_EQ(SandBoxExternalAuthorType::DENY_START_ABILITY, stub->lastAuthType_);
    EXPECT_EQ(789, stub->lastRequestId_);
    EXPECT_EQ(DLP_OK, stub->lastResultCode_);
}

/**
 * @tc.name: OnRemoteRequest010
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(DlpSandboxAuthCallbackStubTest, OnRemoteRequest010, TestSize.Level1)
{
    sptr<TestSandboxAuthCallbackStub> stub = new (std::nothrow) TestSandboxAuthCallbackStub();
    ASSERT_NE(stub, nullptr);
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    ASSERT_TRUE(data.WriteInterfaceToken(DlpSandboxAuthCallbackStub::GetDescriptor()));
    ASSERT_TRUE(data.WriteInt32(INT32_MAX));
    ASSERT_TRUE(data.WriteInt32(static_cast<int32_t>(SandBoxExternalAuthorType::DENY_START_ABILITY)));
    ASSERT_TRUE(data.WriteInt32(-1));

    int32_t ret = stub->OnRemoteRequest(
        static_cast<uint32_t>(IDlpSandboxAuthCallback::InterfaceCode::ON_AUTH_RESULT), data, reply, option);
    EXPECT_EQ(DLP_OK, ret);
    EXPECT_EQ(1, stub->callCount_);
    EXPECT_EQ(INT32_MAX, stub->lastRequestId_);
    EXPECT_EQ(-1, stub->lastResultCode_);
}

/**
 * @tc.name: OnRemoteRequest011
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(DlpSandboxAuthCallbackStubTest, OnRemoteRequest011, TestSize.Level1)
{
    sptr<TestSandboxAuthCallbackStub> stub = new (std::nothrow) TestSandboxAuthCallbackStub();
    ASSERT_NE(stub, nullptr);
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    ASSERT_TRUE(data.WriteInterfaceToken(DlpSandboxAuthCallbackStub::GetDescriptor()));
    ASSERT_TRUE(data.WriteInt32(0));
    ASSERT_TRUE(data.WriteInt32(static_cast<int32_t>(SandBoxExternalAuthorType::ALLOW_START_ABILITY)));
    ASSERT_TRUE(data.WriteInt32(INT32_MAX));

    int32_t ret = stub->OnRemoteRequest(
        static_cast<uint32_t>(IDlpSandboxAuthCallback::InterfaceCode::ON_AUTH_RESULT), data, reply, option);
    EXPECT_EQ(DLP_OK, ret);
    EXPECT_EQ(1, stub->callCount_);
    EXPECT_EQ(0, stub->lastRequestId_);
    EXPECT_EQ(INT32_MAX, stub->lastResultCode_);
    EXPECT_EQ(SandBoxExternalAuthorType::ALLOW_START_ABILITY, stub->lastAuthType_);
}

/**
 * @tc.name: OnRemoteRequest008
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(DlpSandboxAuthCallbackStubTest, OnRemoteRequest008, TestSize.Level0)
{
    sptr<TestSandboxAuthCallbackStub> stub = new (std::nothrow) TestSandboxAuthCallbackStub();
    ASSERT_NE(stub, nullptr);
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    ASSERT_TRUE(data.WriteInterfaceToken(DlpSandboxAuthCallbackStub::GetDescriptor()));
    constexpr uint32_t unknownCode = 0x1234;

    int32_t ret = stub->OnRemoteRequest(unknownCode, data, reply, option);
    EXPECT_NE(DLP_OK, ret);
    EXPECT_EQ(0, stub->callCount_);
}

/**
 * @tc.name: OnRemoteRequest009
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(DlpSandboxAuthCallbackStubTest, OnRemoteRequest009, TestSize.Level0)
{
    sptr<TestSandboxAuthCallbackStub> stub = new (std::nothrow) TestSandboxAuthCallbackStub();
    ASSERT_NE(stub, nullptr);
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    ASSERT_TRUE(data.WriteInterfaceToken(u"ohos.invalid.descriptor"));
    ASSERT_TRUE(data.WriteInt32(1));
    ASSERT_TRUE(data.WriteInt32(static_cast<int32_t>(SandBoxExternalAuthorType::ALLOW_START_ABILITY)));
    ASSERT_TRUE(data.WriteInt32(DLP_OK));

    int32_t ret = stub->OnRemoteRequest(
        static_cast<uint32_t>(IDlpSandboxAuthCallback::InterfaceCode::ON_AUTH_RESULT), data, reply, option);
    EXPECT_EQ(DLP_SERVICE_ERROR_IPC_REQUEST_FAIL, ret);
    EXPECT_EQ(0, stub->callCount_);
}

/**
 * @tc.name: OnRemoteRequestConcurrent001
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(DlpSandboxAuthCallbackStubTest, OnRemoteRequestConcurrent001, TestSize.Level1)
{
    sptr<ConcurrentSandboxAuthCallbackStub> stub = new (std::nothrow) ConcurrentSandboxAuthCallbackStub();
    ASSERT_NE(stub, nullptr);
    constexpr int32_t threadCount = 16;
    std::vector<std::thread> threads;
    std::vector<int32_t> retCodes(threadCount, DLP_SERVICE_ERROR_IPC_REQUEST_FAIL);

    for (int32_t i = 0; i < threadCount; ++i) {
        threads.emplace_back([stub, i, &retCodes]() {
            const int32_t requestId = i + 1;
            const SandBoxExternalAuthorType authType = (i % 2 == 0) ?
                SandBoxExternalAuthorType::ALLOW_START_ABILITY : SandBoxExternalAuthorType::DENY_START_ABILITY;
            const int32_t resultCode = i * 10;
            MessageParcel data;
            MessageParcel reply;
            MessageOption option;
            bool writeOk = data.WriteInterfaceToken(DlpSandboxAuthCallbackStub::GetDescriptor());
            writeOk = writeOk && data.WriteInt32(requestId);
            writeOk = writeOk && data.WriteInt32(static_cast<int32_t>(authType));
            writeOk = writeOk && data.WriteInt32(resultCode);
            if (writeOk) {
                retCodes[i] = stub->OnRemoteRequest(
                    static_cast<uint32_t>(IDlpSandboxAuthCallback::InterfaceCode::ON_AUTH_RESULT), data, reply, option);
            } else {
                retCodes[i] = DLP_SERVICE_ERROR_PARCEL_OPERATE_FAIL;
            }
        });
    }
    for (auto& t : threads) {
        t.join();
    }

    EXPECT_EQ(threadCount, stub->callCount_.load());
    EXPECT_EQ(static_cast<size_t>(threadCount), stub->results_.size());
    for (int32_t i = 0; i < threadCount; ++i) {
        EXPECT_EQ(DLP_OK, retCodes[i]);
        const int32_t requestId = i + 1;
        auto it = stub->results_.find(requestId);
        ASSERT_NE(stub->results_.end(), it);
        const SandBoxExternalAuthorType expectedAuthType = (i % 2 == 0) ?
            SandBoxExternalAuthorType::ALLOW_START_ABILITY : SandBoxExternalAuthorType::DENY_START_ABILITY;
        EXPECT_EQ(expectedAuthType, it->second.first);
        EXPECT_EQ(i * 10, it->second.second);
    }
}
