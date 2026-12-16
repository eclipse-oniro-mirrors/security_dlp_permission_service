/*
 * Copyright (c) 2026 Huawei Device Co., Ltd.
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#include "getsandboxexternalauthorizationasyncstub_fuzzer.h"

#include <memory>
#include <string>

#include "accesstoken_kit.h"
#include "dlp_permission.h"
#include "dlp_permission_log.h"
#include "dlp_sandbox_auth_callback_stub.h"
#include "idlp_permission_service.h"
#include "message_option.h"
#include "message_parcel.h"
#include "securec.h"
#include "token_setproc.h"

using namespace OHOS;
using namespace OHOS::Security::DlpPermission;
using namespace OHOS::Security::AccessToken;

namespace {
constexpr uint64_t SYSTEM_APP_MASK = 0x100000000;
constexpr int32_t DEFAULT_USER_ID = 100;
constexpr int32_t SA_ID_DLP_PERMISSION_SERVICE = 3521;
constexpr size_t INT32_FIELD_NUM = 2;
static std::shared_ptr<DlpPermissionService> g_dlpFuzzService;

// In-process callback stub: SA calls back to this stub through the Proxy created by iface_cast,
// covering both ends of the callback path.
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
    int32_t sandboxUid = ReadInt32At(data, size, 0);
    int32_t requestId = ReadInt32At(data, size, sizeof(int32_t));
    std::string bundleName(reinterpret_cast<const char*>(data + sizeof(int32_t) * INT32_FIELD_NUM),
        size - sizeof(int32_t) * INT32_FIELD_NUM);
    AAFwk::Want want;
    want.SetBundle(bundleName);

    sptr<FuzzSandboxAuthCallbackStub> callback = new (std::nothrow) FuzzSandboxAuthCallbackStub();
    if (callback == nullptr) {
        return;
    }
    MessageParcel datas;
    datas.WriteInterfaceToken(IDlpPermissionService::GetDescriptor());
    datas.WriteInt32(sandboxUid);
    datas.WriteParcelable(&want);
    datas.WriteInt32(requestId);
    datas.WriteRemoteObject(callback->AsObject());

    uint32_t code = static_cast<uint32_t>(
        IDlpPermissionServiceIpcCode::COMMAND_GET_SANDBOX_EXTERNAL_AUTHORIZATION_ASYNC);
    MessageParcel reply;
    MessageOption option;
    auto& service = g_dlpFuzzService;
    (void)service->RegisterAppStateObserver();
    service->OnRemoteRequest(code, datas, reply, option);
}

bool GetSandboxExternalAuthorizationAsyncStubFuzzTest(const uint8_t* data, size_t size)
{
    FuzzTest(data, size);
    return true;
}
}  // namespace OHOS

/* Fuzzer entry point */
extern "C" int LLVMFuzzerInitialize(int *argc, char ***argv)
{
    AccessTokenIDEx tokenIdEx = AccessTokenKit::GetHapTokenIDEx(DEFAULT_USER_ID, "com.ohos.dlpmanager", 0);
    tokenIdEx.tokenIDEx |= SYSTEM_APP_MASK;
    SetSelfTokenID(tokenIdEx.tokenIDEx);
    g_dlpFuzzService = std::make_shared<OHOS::Security::DlpPermission::DlpPermissionService>(
        SA_ID_DLP_PERMISSION_SERVICE, true);
    return 0;
}

/* Fuzzer entry point */
extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    /* Run your code on data */
    OHOS::GetSandboxExternalAuthorizationAsyncStubFuzzTest(data, size);
    return 0;
}
