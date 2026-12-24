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

#include "napi_dfx_call_scope.h"

#include <cstdint>
#include <utility>

#include "dlp_permission_client.h"
#include "dlp_permission_log.h"

namespace OHOS {
namespace Security {
namespace DlpPermission {
namespace {
static constexpr OHOS::HiviewDFX::HiLogLabel LABEL = {LOG_CORE, SECURITY_DOMAIN_DLP_PERMISSION,
    "NapiDfxCallScope"};
}

NapiDfxCallScope::NapiDfxCallScope(std::string funcName)
    : funcName_(std::move(funcName)), startTime_(std::chrono::steady_clock::now()) {}

NapiDfxCallScope::~NapiDfxCallScope()
{
    int64_t elapsedMs = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now() - startTime_).count();
    if (elapsedMs < 0) {
        elapsedMs = 0;
    }
    if (elapsedMs > INT32_MAX) {
        elapsedMs = INT32_MAX;
    }
    int32_t ret = DlpPermissionClient::GetInstance().ReportInterfaceCall(
        funcName_, static_cast<int32_t>(elapsedMs));
    if (ret != DLP_OK) {
        DLP_LOG_DEBUG(LABEL, "forward interface call statistic failed, func=%{public}s ret=%{public}d",
            funcName_.c_str(), ret);
    }
}
}  // namespace DlpPermission
}  // namespace Security
}  // namespace OHOS
