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

#include "dlp_sandbox_auth_proxy.h"
#include "dlp_permission.h"
#include "dlp_permission_log.h"

namespace OHOS {
namespace Security {
namespace DlpPermission {
namespace {
static constexpr OHOS::HiviewDFX::HiLogLabel LABEL = {
    LOG_CORE, SECURITY_DOMAIN_DLP_PERMISSION, "DlpSandboxAuthProxy"};
}

void DlpSandboxAuthProxy::OnAuthResult(int32_t requestId,
    SandBoxExternalAuthorType authType, int32_t resultCode)
{
    MessageParcel data;
    if (!data.WriteInterfaceToken(IDlpSandboxAuthCallback::GetDescriptor())) {
        DLP_LOG_ERROR(LABEL, "Write descriptor fail");
        return;
    }
    if (!data.WriteInt32(requestId)) {
        DLP_LOG_ERROR(LABEL, "Write requestId fail");
        return;
    }
    if (!data.WriteInt32(static_cast<int32_t>(authType))) {
        DLP_LOG_ERROR(LABEL, "Write authType fail");
        return;
    }
    if (!data.WriteInt32(resultCode)) {
        DLP_LOG_ERROR(LABEL, "Write resultCode fail");
        return;
    }

    MessageParcel reply;
    MessageOption option(MessageOption::TF_ASYNC);
    int32_t ret = SendRequest(
        static_cast<uint32_t>(IDlpSandboxAuthCallback::InterfaceCode::ON_AUTH_RESULT), data, reply, option);
    if (ret != DLP_OK) {
        DLP_LOG_ERROR(LABEL, "SendRequest fail, requestId=%{public}d ret=%{public}d", requestId, ret);
    }
}

int32_t DlpSandboxAuthProxy::SendRequest(uint32_t code, MessageParcel& data,
    MessageParcel& reply, MessageOption& option)
{
    sptr<IRemoteObject> remote = Remote();
    if (remote == nullptr) {
        DLP_LOG_ERROR(LABEL, "Remote service is null");
        return DLP_SERVICE_ERROR_IPC_REQUEST_FAIL;
    }
    return remote->SendRequest(code, data, reply, option);
}
}  // namespace DlpPermission
}  // namespace Security
}  // namespace OHOS
