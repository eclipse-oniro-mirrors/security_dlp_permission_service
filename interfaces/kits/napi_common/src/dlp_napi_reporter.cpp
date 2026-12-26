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

#include "dlp_napi_reporter.h"

#include <utility>
#include <vector>

#include "accesstoken_kit.h"
#include "dlp_dfx_define.h"
#include "dlp_permission.h"
#include "dlp_permission_log.h"
#include "hisysevent.h"
#include "token_setproc.h"

namespace OHOS {
namespace Security {
namespace DlpPermission {
namespace {
static constexpr OHOS::HiviewDFX::HiLogLabel LABEL = {LOG_CORE, SECURITY_DOMAIN_DLP_PERMISSION, "DlpNapiReporter"};
}  // namespace

DlpNapiReporter& DlpNapiReporter::GetInstance()
{
    static DlpNapiReporter instance;
    return instance;
}

DlpNapiReporter::DlpNapiReporter() {}

DlpNapiReporter::~DlpNapiReporter() {}

const DlpNapiReporter::CallerInfo& DlpNapiReporter::GetCallerInfo()
{
    static CallerInfo callerInfo = []() {
        CallerInfo info;
        info.bundleName = UNKNOWN_CALLER_NAME;
        Security::AccessToken::AccessTokenID tokenId = GetSelfTokenID();
        Security::AccessToken::HapTokenInfo hapTokenInfo;
        // 0 is the success return value of AccessTokenKit::GetHapTokenInfo
        if (Security::AccessToken::AccessTokenKit::GetHapTokenInfo(tokenId, hapTokenInfo) == 0) {
            if (!hapTokenInfo.bundleName.empty()) {
                info.bundleName = hapTokenInfo.bundleName;
            }
            info.osAccountId = static_cast<int64_t>(hapTokenInfo.userID);
        } else {
            DLP_LOG_INFO(LABEL, "GetHapTokenInfo failed, use default caller info");
        }
        return info;
    }();
    return callerInfo;
}

void DlpNapiReporter::ReportInterfaceFault(const std::string& funcName, int32_t errCode,
    const std::string& faultInfo)
{
    if (funcName.empty()) {
        return;
    }
    const CallerInfo& caller = GetCallerInfo();
    std::vector<std::string> callerNames = { caller.bundleName };
    int ret = HiSysEventWrite(HiviewDFX::HiSysEvent::Domain::DLP, EVENT_INTERFACE_FAULT,
        HiviewDFX::HiSysEvent::EventType::FAULT,
        PARAM_MODULE_NAME, std::string(DLP_NAPI_MODULE_NAME), PARAM_APP_VERSION_ID, std::string(DLP_KIT_VERSION),
        PARAM_CALLER_NAME, callerNames, PARAM_FUNC_NAME, funcName, PARAM_OS_ACCOUNT_ID, caller.osAccountId,
        PARAM_ERROR_CODE, static_cast<int64_t>(errCode), PARAM_FAULT_INFO, faultInfo);
    if (ret < 0) {
        DLP_LOG_ERROR(LABEL, "report %{public}s failed, func=%{public}s err=%{public}d ret=%{public}d",
            EVENT_INTERFACE_FAULT, funcName.c_str(), errCode, ret);
    }
}

DlpNapiCallScope::DlpNapiCallScope(std::string funcName) : funcName_(std::move(funcName)) {}

DlpNapiCallScope::~DlpNapiCallScope()
{
    if (errCode_ != DLP_OK) {
        DlpNapiReporter::GetInstance().ReportInterfaceFault(funcName_, errCode_, faultInfo_);
    }
}

void DlpNapiCallScope::SetFault(int32_t errCode, const std::string& faultInfo)
{
    errCode_ = errCode;
    faultInfo_ = faultInfo;
}
}  // namespace DlpPermission
}  // namespace Security
}  // namespace OHOS
