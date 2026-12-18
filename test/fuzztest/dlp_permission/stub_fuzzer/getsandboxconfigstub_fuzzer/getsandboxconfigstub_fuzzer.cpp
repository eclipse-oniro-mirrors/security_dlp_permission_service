/*
 * Copyright (c) 2023 Huawei Device Co., Ltd.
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

#include "getsandboxconfigstub_fuzzer.h"
#include <iostream>
#include <string>
#include <thread>
#include <vector>
#include "accesstoken_kit.h"
#include "bundle_info.h"
#include "bundle_manager_adapter.h"
#include "bundle_mgr_interface.h"
#include "dlp_permission.h"
#include "dlp_permission_log.h"
#include "idlp_permission_service.h"
#include "securec.h"
#include "token_setproc.h"

using namespace OHOS::Security::DlpPermission;
using namespace OHOS::Security::AccessToken;
const int32_t DEFAULT_USERID = 100;

int32_t GetCallingUserId(void)
{
    return DEFAULT_USERID;
}
namespace OHOS {
namespace Security {
namespace DlpPermission {
bool BundleManagerAdapter::GetBundleInfo(const std::string &bundleName, int32_t flag,
    AppExecFwk::BundleInfo &bundleInfo, int32_t userId)
{
    return true;
}
}
}
}

namespace {
static const uint64_t SYSTEM_APP_MASK = 0x100000000;
static const int32_t DEFAULT_USER_ID = 100;
} // namespace

namespace OHOS {
static constexpr int32_t SA_ID_DLP_PERMISSION_SERVICE = 3521;
static std::shared_ptr<DlpPermissionService> g_dlpFuzzService;
static std::shared_ptr<DlpPermissionService> g_dlpFuzzService1;

static void FuzzTest(const uint8_t* data, size_t size)
{
    if ((data == nullptr) || (size == 0)) {
        return;
    }
    MessageParcel datas;
    datas.WriteInterfaceToken(IDlpPermissionService::GetDescriptor());
    uint32_t code = static_cast<uint32_t>(IDlpPermissionServiceIpcCode::COMMAND_GET_SANDBOX_APP_CONFIG);
    MessageParcel reply;
    MessageOption option;
    auto& service = g_dlpFuzzService;
    service->OnRemoteRequest(code, datas, reply, option);

    MessageParcel datas1;
    datas1.WriteInterfaceToken(IDlpPermissionService::GetDescriptor());
    MessageParcel reply1;
    MessageOption option1;
    auto& service1 = g_dlpFuzzService1;
    service1->OnRemoteRequest(code, datas1, reply1, option1);
}

bool SetSandboxConfigFuzzTest(const uint8_t* data, size_t size)
{
    FuzzTest(data, size);
    return true;
}
} // namespace OHOS

/* Fuzzer entry point */
extern "C" int LLVMFuzzerInitialize(int *argc, char ***argv)
{
    AccessTokenIDEx tokenIdEx = AccessTokenKit::GetHapTokenIDEx(DEFAULT_USER_ID, "com.ohos.dlpmanager", 0);
    tokenIdEx.tokenIDEx |= SYSTEM_APP_MASK;
    SetSelfTokenID(tokenIdEx.tokenIDEx);
    OHOS::g_dlpFuzzService = std::make_shared<OHOS::Security::DlpPermission::DlpPermissionService>(
        OHOS::SA_ID_DLP_PERMISSION_SERVICE, true);
    OHOS::g_dlpFuzzService->appStateObserver_ = new (std::nothrow) AppStateObserver();
    OHOS::g_dlpFuzzService1 = std::make_shared<OHOS::Security::DlpPermission::DlpPermissionService>(
        OHOS::SA_ID_DLP_PERMISSION_SERVICE, false);
    OHOS::g_dlpFuzzService1->appStateObserver_ = new (std::nothrow) AppStateObserver();
    return 0;
}

/* Fuzzer entry point */
extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    /* Run your code on data */
    OHOS::SetSandboxConfigFuzzTest(data, size);
    return 0;
}
