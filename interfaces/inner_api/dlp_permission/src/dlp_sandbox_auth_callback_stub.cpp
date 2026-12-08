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

#include "dlp_sandbox_auth_callback_stub.h"
#include "dlp_permission.h"
#include "dlp_permission_log.h"
#include "ipc_object_stub.h"

namespace OHOS {
namespace Security {
namespace DlpPermission {
namespace {
static constexpr OHOS::HiviewDFX::HiLogLabel LABEL = {
    LOG_CORE, SECURITY_DOMAIN_DLP_PERMISSION, "DlpSandboxAuthCallbackStub"};
}

int32_t DlpSandboxAuthCallbackStub::OnRemoteRequest(
    uint32_t code, MessageParcel& data, MessageParcel& reply, MessageOption& option)
{
    std::u16string descriptor = DlpSandboxAuthCallbackStub::GetDescriptor();
    std::u16string remoteDescriptor = data.ReadInterfaceToken();
    if (descriptor != remoteDescriptor) {
        DLP_LOG_ERROR(LABEL, "OnRemoteRequest failed, descriptor is not matched");
        return DLP_SERVICE_ERROR_IPC_REQUEST_FAIL;
    }

    switch (code) {
        case static_cast<uint32_t>(IDlpSandboxAuthCallback::InterfaceCode::ON_AUTH_RESULT): {
            int32_t requestId = 0;
            if (!data.ReadInt32(requestId)) {
                DLP_LOG_ERROR(LABEL, "Read requestId fail");
                return DLP_SERVICE_ERROR_PARCEL_OPERATE_FAIL;
            }
            int32_t authTypeValue = 0;
            if (!data.ReadInt32(authTypeValue)) {
                DLP_LOG_ERROR(LABEL, "Read authType fail");
                return DLP_SERVICE_ERROR_PARCEL_OPERATE_FAIL;
            }
            int32_t resultCode = 0;
            if (!data.ReadInt32(resultCode)) {
                DLP_LOG_ERROR(LABEL, "Read resultCode fail");
                return DLP_SERVICE_ERROR_PARCEL_OPERATE_FAIL;
            }
            SandBoxExternalAuthorType authType = SandBoxExternalAuthorType::DENY_START_ABILITY;
            if (authTypeValue == static_cast<int32_t>(SandBoxExternalAuthorType::ALLOW_START_ABILITY)) {
                authType = SandBoxExternalAuthorType::ALLOW_START_ABILITY;
            } else if (authTypeValue != static_cast<int32_t>(SandBoxExternalAuthorType::DENY_START_ABILITY)) {
                DLP_LOG_ERROR(LABEL, "invalid authType %{public}d, treat as DENY", authTypeValue);
            }
            OnAuthResult(requestId, authType, resultCode);
            return DLP_OK;
        }
        default:
            return IPCObjectStub::OnRemoteRequest(code, data, reply, option);
    }
}
}  // namespace DlpPermission
}  // namespace Security
}  // namespace OHOS
