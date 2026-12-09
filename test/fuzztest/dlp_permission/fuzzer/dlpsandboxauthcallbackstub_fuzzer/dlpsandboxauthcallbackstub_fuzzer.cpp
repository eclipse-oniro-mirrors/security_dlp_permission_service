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

#include "dlpsandboxauthcallbackstub_fuzzer.h"

#include <cstring>

#include "dlp_permission.h"
#include "message_option.h"
#include "message_parcel.h"

using namespace OHOS;
using namespace OHOS::Security::DlpPermission;

namespace {
class FuzzSandboxAuthCallbackStub : public DlpSandboxAuthCallbackStub {
public:
    void OnAuthResult(int32_t requestId, SandBoxExternalAuthorType authType, int32_t resultCode) override
    {
        (void)requestId;
        (void)authType;
        (void)resultCode;
    }
};

int32_t ReadInt32At(const uint8_t* data, size_t size, size_t offset)
{
    int32_t value = 0;
    if (offset + sizeof(int32_t) <= size) {
        std::memcpy(&value, data + offset, sizeof(int32_t));
    }
    return value;
}
}  // namespace

namespace OHOS {
static void FuzzTest(const uint8_t* data, size_t size)
{
    if (data == nullptr || size == 0) {
        return;
    }
    sptr<FuzzSandboxAuthCallbackStub> stub = new (std::nothrow) FuzzSandboxAuthCallbackStub();
    if (stub == nullptr) {
        return;
    }
    MessageParcel datas;
    MessageParcel reply;
    MessageOption option;
    // Build an invalid descriptor for half of the inputs to cover the descriptor mismatch branch.
    if ((data[0] & 0x01) == 0) {
        datas.WriteInterfaceToken(DlpSandboxAuthCallbackStub::GetDescriptor());
    } else {
        datas.WriteInterfaceToken(u"ohos.invalid.descriptor");
    }
    // Write fields one by one based on input length to cover each read-failure branch of
    // requestId/authType/resultCode.
    if (size > 1) {
        datas.WriteInt32(ReadInt32At(data, size, 1));
    }
    if (size > 5) {
        datas.WriteInt32(ReadInt32At(data, size, 5));
    }
    if (size > 9) {
        datas.WriteInt32(ReadInt32At(data, size, 9));
    }
    uint32_t code = static_cast<uint32_t>(IDlpSandboxAuthCallback::InterfaceCode::ON_AUTH_RESULT);
    if ((data[0] & 0x02) != 0) {
        code = 0x1234;
    }
    stub->OnRemoteRequest(code, datas, reply, option);
}

bool DlpSandboxAuthCallbackStubFuzzTest(const uint8_t* data, size_t size)
{
    FuzzTest(data, size);
    return true;
}
}  // namespace OHOS

/* Fuzzer entry point */
extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    /* Run your code on data */
    OHOS::DlpSandboxAuthCallbackStubFuzzTest(data, size);
    return 0;
}
