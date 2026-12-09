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

#include "dlpsandboxauthproxy_fuzzer.h"

#include "dlp_permission.h"
#include "ipc_object_stub.h"
#include "message_option.h"
#include "message_parcel.h"
#include "securec.h"

using namespace OHOS;
using namespace OHOS::Security::DlpPermission;

namespace {
constexpr size_t INT32_FIELD_NUM = 3;
constexpr size_t AUTH_TYPE_OFFSET = sizeof(int32_t);
constexpr size_t RESULT_CODE_OFFSET = AUTH_TYPE_OFFSET + sizeof(int32_t);

// Remote object stub: intercepts SendRequest so the Proxy serialization and send path
// can be covered in-process.
class FuzzAuthRemoteObject : public IPCObjectStub {
public:
    FuzzAuthRemoteObject() : IPCObjectStub(u"fuzz.sandbox.auth.remote") {}

    int SendRequest(uint32_t code, MessageParcel& data, MessageParcel& reply, MessageOption& option) override
    {
        (void)code;
        (void)data;
        (void)reply;
        (void)option;
        return DLP_OK;
    }
};

int32_t ReadInt32At(const uint8_t* data, size_t size, size_t offset)
{
    int32_t value = 0;
    if (offset + sizeof(int32_t) <= size) {
        if (memcpy_s(&value, sizeof(value), data + offset, sizeof(int32_t)) != EOK) {
            return 0;
        }
    }
    return value;
}
}  // namespace

namespace OHOS {
static void FuzzTest(const uint8_t* data, size_t size)
{
    if (data == nullptr || size < sizeof(int32_t) * INT32_FIELD_NUM) {
        return;
    }
    int32_t requestId = ReadInt32At(data, size, 0);
    int32_t authTypeValue = ReadInt32At(data, size, AUTH_TYPE_OFFSET);
    int32_t resultCode = ReadInt32At(data, size, RESULT_CODE_OFFSET);
    SandBoxExternalAuthorType authType = static_cast<SandBoxExternalAuthorType>(authTypeValue);

    // Use a null remote for half of the inputs to cover the SendRequest remote==nullptr branch.
    sptr<IRemoteObject> remote;
    if ((requestId & 0x01) == 0) {
        remote = new (std::nothrow) FuzzAuthRemoteObject();
    }
    DlpSandboxAuthProxy proxy(remote);
    proxy.OnAuthResult(requestId, authType, resultCode);
}

bool DlpSandboxAuthProxyFuzzTest(const uint8_t* data, size_t size)
{
    FuzzTest(data, size);
    return true;
}
}  // namespace OHOS

/* Fuzzer entry point */
extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    /* Run your code on data */
    OHOS::DlpSandboxAuthProxyFuzzTest(data, size);
    return 0;
}
