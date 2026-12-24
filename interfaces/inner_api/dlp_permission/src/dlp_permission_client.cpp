/*
 * Copyright (c) 2023-2024 Huawei Device Co., Ltd.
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

#include "dlp_permission_client.h"
#include <unistd.h>
#include "accesstoken_kit.h"
#include "dlp_permission_async_stub.h"
#include "dlp_permission_log.h"
#include "dlp_permission_service_proxy.h"
#include "ipc_skeleton.h"
#include "iservice_registry.h"
#include "os_account_manager.h"
#include "permission_policy.h"
#include "token_setproc.h"
#include "parameters.h"
#include "param_wrapper.h"

namespace OHOS {
namespace Security {
namespace DlpPermission {
using namespace OHOS::Security::AccessToken;
namespace {
static constexpr OHOS::HiviewDFX::HiLogLabel LABEL = {LOG_CORE, SECURITY_DOMAIN_DLP_PERMISSION, "DlpPermissionClient"};
static const int32_t DLP_PERMISSION_LOAD_SA_TIMEOUT_MS = 4000;
static const uint32_t MAX_CALLBACK_MAP_SIZE = 100;
static const std::string GRANT_SENSITIVE_PERMISSIONS = "ohos.permission.GRANT_SENSITIVE_PERMISSIONS";
static const std::string DLP_ENABLE = "const.dlp.dlp_enable";
static const std::string TRUE_VALUE = "true";
static constexpr int32_t DLP_PERMISSION_SERVICE_SA_ID = 3521;

static int32_t CheckSandboxFlag(AccessToken::AccessTokenID tokenId, bool& sandboxFlag)
{
    int32_t res = AccessToken::AccessTokenKit::GetHapDlpFlag(tokenId);
    if (res < 0) {
        DLP_LOG_ERROR(LABEL, "Invalid tokenId");
        sandboxFlag = false;
        return res;
    }
    sandboxFlag = (res == 1);
    return DLP_OK;
}
}  // namespace

DlpPermissionClient& DlpPermissionClient::GetInstance()
{
    static DlpPermissionClient instance;
    return instance;
}

DlpPermissionClient::DlpPermissionClient()
{}

DlpPermissionClient::~DlpPermissionClient()
{
    CleanUpResource();
}

void DlpPermissionClient::CleanUpResource()
{
    DLP_LOG_INFO(LABEL, "start CleanUpResource.");
    std::unique_lock<std::mutex> lock(proxyMutex_);
    if (proxy_ == nullptr) {
        return;
    }
    auto remoteObj = proxy_->AsObject();
    if (remoteObj == nullptr) {
        return;
    }
    if (serviceDeathObserver_ != nullptr) {
        DLP_LOG_INFO(LABEL, "start removeDeathRecipient.");
        remoteObj->RemoveDeathRecipient(serviceDeathObserver_);
        serviceDeathObserver_ = nullptr;
    }
    proxy_ = nullptr;
    DLP_LOG_INFO(LABEL, "CleanUpResource end.");
}

static bool IsFeatureProvidedWithDlp()
{
    std::string value = OHOS::system::GetParameter(DLP_ENABLE, "");
    return (value == TRUE_VALUE);
}

int32_t DlpPermissionClient::GenerateDlpCertificate(
    const PermissionPolicy& policy, std::shared_ptr<GenerateDlpCertificateCallback> callback)
{
    if (!policy.IsValid() || callback == nullptr) {
        return DLP_SERVICE_ERROR_VALUE_INVALID;
    }
    auto proxy = GetProxy(true);
    if (proxy == nullptr) {
        DLP_LOG_ERROR(LABEL, "Proxy is null");
        return DLP_SERVICE_ERROR_SERVICE_NOT_EXIST;
    }

    sptr<DlpPolicyParcel> policyParcel = new (std::nothrow) DlpPolicyParcel();
    if (policyParcel == nullptr) {
        DLP_LOG_ERROR(LABEL, "New memory fail");
        return DLP_SERVICE_ERROR_MEMORY_OPERATE_FAIL;
    }
    policyParcel->policyParams_.CopyPermissionPolicy(policy);

    sptr<IDlpPermissionCallback> asyncStub = new (std::nothrow) DlpPermissionAsyncStub(callback);
    if (asyncStub == nullptr) {
        DLP_LOG_ERROR(LABEL, "New memory fail");
        return DLP_SERVICE_ERROR_MEMORY_OPERATE_FAIL;
    }

    return proxy->GenerateDlpCertificate(policyParcel, asyncStub);
}

int32_t DlpPermissionClient::ParseDlpCertificate(sptr<CertParcel>& certParcel,
    std::shared_ptr<ParseDlpCertificateCallback> callback, const std::string& appId, bool offlineAccess)
{
    if (callback == nullptr || certParcel == nullptr || certParcel->cert.size() == 0) {
        return DLP_SERVICE_ERROR_VALUE_INVALID;
    }
    auto proxy = GetProxy(true);
    if (proxy == nullptr) {
        DLP_LOG_ERROR(LABEL, "Proxy is null");
        return DLP_SERVICE_ERROR_SERVICE_NOT_EXIST;
    }

    sptr<IDlpPermissionCallback> asyncStub = new (std::nothrow) DlpPermissionAsyncStub(callback);
    if (asyncStub == nullptr) {
        DLP_LOG_ERROR(LABEL, "New memory fail");
        return DLP_SERVICE_ERROR_MEMORY_OPERATE_FAIL;
    }

    return proxy->ParseDlpCertificate(certParcel, asyncStub, appId, offlineAccess);
}

int32_t DlpPermissionClient::GetWaterMark(const bool waterMarkConfig,
    std::shared_ptr<GetWaterMarkCallback> callback)
{
    if (callback == nullptr || !waterMarkConfig) {
        DLP_LOG_ERROR(LABEL, "GetWaterMark no callback.");
        return DLP_SERVICE_ERROR_VALUE_INVALID;
    }
    auto proxy = GetProxy(true);
    if (proxy == nullptr) {
        DLP_LOG_ERROR(LABEL, "Proxy is null");
        return DLP_SERVICE_ERROR_SERVICE_NOT_EXIST;
    }

    sptr<IDlpPermissionCallback> asyncStub = new (std::nothrow) DlpPermissionAsyncStub(callback);
    if (asyncStub == nullptr) {
        DLP_LOG_ERROR(LABEL, "GetWaterMark new memory fail");
        return DLP_SERVICE_ERROR_MEMORY_OPERATE_FAIL;
    }

    return proxy->GetWaterMark(waterMarkConfig, asyncStub);
}

int32_t DlpPermissionClient::GetDomainAccountNameInfo(std::string& accountNameInfo)
{
    auto proxy = GetProxy(false);
    if (proxy == nullptr) {
        DLP_LOG_ERROR(LABEL, "Proxy is null, dlpmgr service no start.");
        return DLP_SERVICE_ERROR_SERVICE_NOT_EXIST;
    }
    return proxy->GetDomainAccountNameInfo(accountNameInfo);
}

int32_t DlpPermissionClient::GetAbilityInfos(const AAFwk::Want& want, int32_t flags, int32_t userId,
    std::vector<AppExecFwk::AbilityInfo> &abilityInfos)
{
    auto proxy = GetProxy(true);
    if (proxy == nullptr) {
        DLP_LOG_ERROR(LABEL, "Proxy is null, dlpmgr service no start.");
        return DLP_SERVICE_ERROR_SERVICE_NOT_EXIST;
    }
    return proxy->GetAbilityInfos(want, flags, userId, abilityInfos);
}

int32_t DlpPermissionClient::SetWaterMark(const int32_t pid)
{
    auto proxy = GetProxy(false);
    if (proxy == nullptr) {
        DLP_LOG_ERROR(LABEL, "Proxy is null, dlpmgr service no start.");
        return DLP_SERVICE_ERROR_SERVICE_NOT_EXIST;
    }
    return proxy->SetWaterMark(pid);
}

int32_t DlpPermissionClient::InstallDlpSandbox(const std::string& bundleName, DLPFileAccess dlpFileAccess,
    int32_t userId, SandboxInfo& sandboxInfo, const std::string& uri)
{
    if (bundleName.empty() ||
        dlpFileAccess > DLPFileAccess::ATOMIC_CONTROL || dlpFileAccess <= DLPFileAccess::NO_PERMISSION || uri.empty() ||
        userId < 0) {
        return DLP_SERVICE_ERROR_VALUE_INVALID;
    }
    auto proxy = GetProxy(true);
    if (proxy == nullptr) {
        DLP_LOG_ERROR(LABEL, "Proxy is null");
        return DLP_SERVICE_ERROR_SERVICE_NOT_EXIST;
    }

    return proxy->InstallDlpSandbox(bundleName, dlpFileAccess, userId, sandboxInfo, uri);
}

int32_t DlpPermissionClient::UninstallDlpSandbox(const std::string& bundleName, int32_t appIndex, int32_t userId)
{
    if (bundleName.empty() || appIndex < 0 || userId < 0) {
        return DLP_SERVICE_ERROR_VALUE_INVALID;
    }
    auto proxy = GetProxy(true);
    if (proxy == nullptr) {
        DLP_LOG_ERROR(LABEL, "Proxy is null");
        return DLP_SERVICE_ERROR_SERVICE_NOT_EXIST;
    }

    return proxy->UninstallDlpSandbox(bundleName, appIndex, userId);
}

static bool CheckAllowAbilityList(const std::string& bundleName)
{
    int32_t userId;
    int32_t res = OHOS::AccountSA::OsAccountManager::GetForegroundOsAccountLocalId(userId);
    if (res != 0) {
        DLP_LOG_ERROR(LABEL, "GetForegroundOsAccountLocalId failed %{public}d", res);
        return false;
    }
    AccessTokenID tokenId = AccessTokenKit::GetHapTokenID(userId, bundleName, 0);
    if (tokenId == 0) {
        DLP_LOG_ERROR(LABEL, "GetHapTokenID is 0");
        return false;
    }
    return PERMISSION_GRANTED == AccessTokenKit::VerifyAccessToken(tokenId, GRANT_SENSITIVE_PERMISSIONS);
}

int32_t DlpPermissionClient::GetSandboxExternalAuthorization(
    int sandboxUid, const AAFwk::Want& want, SandBoxExternalAuthorType& auth)
{
    bool sandboxFlag;
    if (CheckSandboxFlag(IPCSkeleton::GetCallingTokenID(), sandboxFlag) != DLP_OK) {
        return DLP_SERVICE_ERROR_VALUE_INVALID;
    }
    if (!sandboxFlag) {
        DLP_LOG_ERROR(LABEL, "Forbid called by a non-sandbox app");
        return DLP_SERVICE_ERROR_API_ONLY_FOR_SANDBOX_ERROR;
    }
    if (CheckAllowAbilityList(want.GetBundle())) {
        auth = SandBoxExternalAuthorType::ALLOW_START_ABILITY;
        return DLP_OK;
    }
    auto proxy = GetProxy(true);
    if (proxy == nullptr) {
        DLP_LOG_ERROR(LABEL, "Proxy is null, dlpmanager service no start.");
        return DLP_SERVICE_ERROR_SERVICE_NOT_EXIST;
    }

    if (sandboxUid < 0) {
        return DLP_SERVICE_ERROR_VALUE_INVALID;
    }

    return proxy->GetSandboxExternalAuthorization(sandboxUid, want, auth);
}

int32_t DlpPermissionClient::GetSandboxExternalAuthorizationAsync(int32_t sandboxUid,
    const AAFwk::Want& want, int32_t requestId, const sptr<IDlpSandboxAuthCallback>& callback)
{
    if (callback == nullptr) {
        DLP_LOG_ERROR(LABEL, "callback is null, requestId=%{public}d", requestId);
        return DLP_SERVICE_ERROR_PARCEL_OPERATE_FAIL;
    }
    bool sandboxFlag = false;
    int32_t checkRet = CheckSandboxFlag(IPCSkeleton::GetCallingTokenID(), sandboxFlag);
    if (checkRet != DLP_OK) {
        DLP_LOG_ERROR(LABEL, "CheckSandboxFlag fail, requestId=%{public}d ret=%{public}d", requestId, checkRet);
        callback->OnAuthResult(requestId, SandBoxExternalAuthorType::DENY_START_ABILITY,
            DLP_SERVICE_ERROR_VALUE_INVALID);
        return DLP_SERVICE_ERROR_VALUE_INVALID;
    }
    if (!sandboxFlag) {
        DLP_LOG_ERROR(LABEL, "Forbid called by a non-sandbox app, requestId=%{public}d", requestId);
        callback->OnAuthResult(requestId, SandBoxExternalAuthorType::DENY_START_ABILITY,
            DLP_SERVICE_ERROR_API_ONLY_FOR_SANDBOX_ERROR);
        return DLP_SERVICE_ERROR_API_ONLY_FOR_SANDBOX_ERROR;
    }
    if (CheckAllowAbilityList(want.GetBundle())) {
        DLP_LOG_INFO(LABEL, "allow ability list matched, requestId=%{public}d", requestId);
        callback->OnAuthResult(requestId, SandBoxExternalAuthorType::ALLOW_START_ABILITY, DLP_OK);
        return DLP_OK;
    }
    auto proxy = GetProxy(true);
    if (proxy == nullptr) {
        DLP_LOG_ERROR(LABEL, "Proxy is null, dlpmanager service no start, requestId=%{public}d", requestId);
        callback->OnAuthResult(requestId, SandBoxExternalAuthorType::DENY_START_ABILITY,
            DLP_SERVICE_ERROR_SERVICE_NOT_EXIST);
        return DLP_SERVICE_ERROR_SERVICE_NOT_EXIST;
    }
    if (sandboxUid < 0) {
        DLP_LOG_ERROR(LABEL, "sandboxUid is invalid, requestId=%{public}d", requestId);
        callback->OnAuthResult(requestId, SandBoxExternalAuthorType::DENY_START_ABILITY,
            DLP_SERVICE_ERROR_VALUE_INVALID);
        return DLP_SERVICE_ERROR_VALUE_INVALID;
    }
    int32_t ret = proxy->GetSandboxExternalAuthorizationAsync(sandboxUid, want, requestId, callback);
    if (ret != DLP_OK) {
        DLP_LOG_ERROR(LABEL, "async ipc fail, requestId=%{public}d ret=%{public}d", requestId, ret);
        callback->OnAuthResult(requestId, SandBoxExternalAuthorType::DENY_START_ABILITY, ret);
        return ret;
    }
    return ret;
}

int32_t DlpPermissionClient::QueryDlpFileCopyableByTokenId(bool& copyable, uint32_t tokenId)
{
    bool sandboxFlag;
    if ((tokenId == 0) || (CheckSandboxFlag(tokenId, sandboxFlag) != DLP_OK)) {
        return DLP_SERVICE_ERROR_VALUE_INVALID;
    }

    if (!sandboxFlag) {
        DLP_LOG_INFO(LABEL, "it is not a sandbox app");
        copyable = true;
        return DLP_OK;
    }

    auto proxy = GetProxy(true);
    if (proxy == nullptr) {
        DLP_LOG_ERROR(LABEL, "Proxy is null");
        copyable = false;
        return DLP_OK;
    }

    return proxy->QueryDlpFileCopyableByTokenId(copyable, tokenId);
}

int32_t DlpPermissionClient::QueryDlpFileAccess(DLPPermissionInfo& permInfo)
{
    bool sandboxFlag;
    if (CheckSandboxFlag(GetSelfTokenID(), sandboxFlag) != DLP_OK) {
        return DLP_SERVICE_ERROR_VALUE_INVALID;
    }
    if (!sandboxFlag) {
        DLP_LOG_ERROR(LABEL, "Forbid called by a non-sandbox app");
        return DLP_SERVICE_ERROR_API_ONLY_FOR_SANDBOX_ERROR;
    }

    auto proxy = GetProxy(true);
    if (proxy == nullptr) {
        DLP_LOG_INFO(LABEL, "Proxy is null");
        return DLP_CALLBACK_SA_WORK_ABNORMAL;
    }
    sptr<DLPPermissionInfoParcel> permInfoyParcel = new (std::nothrow) DLPPermissionInfoParcel();
    if (permInfoyParcel == nullptr) {
        DLP_LOG_ERROR(LABEL, "New memory fail");
        return DLP_SERVICE_ERROR_MEMORY_OPERATE_FAIL;
    }

    int32_t result = proxy->QueryDlpFileAccess(*permInfoyParcel);
    if (result != DLP_OK) {
        return result;
    }
    permInfo = permInfoyParcel->permInfo_;
    return result;
}

int32_t DlpPermissionClient::IsInDlpSandbox(bool& inSandbox)
{
    bool sandboxFlag;
    if (CheckSandboxFlag(GetSelfTokenID(), sandboxFlag) != DLP_OK) {
        return DLP_SERVICE_ERROR_VALUE_INVALID;
    }

    if (!sandboxFlag) {
        DLP_LOG_DEBUG(LABEL, "it is not a sandbox app");
        inSandbox = false;
        return DLP_OK;
    }

    auto proxy = GetProxy(false);
    if (proxy == nullptr) {
        DLP_LOG_ERROR(LABEL, "Proxy is null");
        inSandbox = true;
        return DLP_OK;
    }

    return proxy->IsInDlpSandbox(inSandbox);
}

int32_t DlpPermissionClient::GetDlpSupportFileType(std::vector<std::string>& supportFileType)
{
    auto proxy = GetProxy(true);
    if (proxy == nullptr) {
        DLP_LOG_INFO(LABEL, "Proxy is null");
        return DLP_CALLBACK_SA_WORK_ABNORMAL;
    }

    return proxy->GetDlpSupportFileType(supportFileType);
}

int32_t DlpPermissionClient::CreateDlpSandboxChangeCallback(
    const std::shared_ptr<DlpSandboxChangeCallbackCustomize> &customizedCb, sptr<DlpSandboxChangeCallback> &callback)
{
    callback = new (std::nothrow) DlpSandboxChangeCallback(customizedCb);
    if (callback == nullptr) {
        DLP_LOG_ERROR(LABEL, "memory allocation for callback failed!");
        return DLP_CALLBACK_SA_WORK_ABNORMAL;
    }
    return DLP_OK;
}

int32_t DlpPermissionClient::RegisterDlpSandboxChangeCallback(
    const std::shared_ptr<DlpSandboxChangeCallbackCustomize> &customizedCb)
{
    if (customizedCb == nullptr) {
        DLP_LOG_ERROR(LABEL, "customizedCb is nullptr");
        return DLP_SERVICE_ERROR_VALUE_INVALID;
    }
    sptr<DlpSandboxChangeCallback> callback = nullptr;
    int32_t result = CreateDlpSandboxChangeCallback(customizedCb, callback);
    if (result != DLP_OK) {
        return result;
    }
    auto proxy = GetProxy(false);
    if (proxy == nullptr) {
        DLP_LOG_ERROR(LABEL, "proxy is null");
        return DLP_CALLBACK_SA_WORK_ABNORMAL;
    }
    return proxy->RegisterDlpSandboxChangeCallback(callback->AsObject());
}

int32_t DlpPermissionClient::UnregisterDlpSandboxChangeCallback(bool &result)
{
    auto proxy = GetProxy(false);
    if (proxy == nullptr) {
        DLP_LOG_ERROR(LABEL, "proxy is null");
        return DLP_CALLBACK_SA_WORK_ABNORMAL;
    }

    return proxy->UnRegisterDlpSandboxChangeCallback(result);
}

int32_t DlpPermissionClient::CreateOpenDlpFileCallback(
    const std::shared_ptr<OpenDlpFileCallbackCustomize>& customizedCb, sptr<OpenDlpFileCallback>& callback)
{
    callback = new (std::nothrow) OpenDlpFileCallback(customizedCb);
    if (!callback) {
        DLP_LOG_ERROR(LABEL, "memory allocation for callback failed!");
        return DLP_SERVICE_ERROR_MEMORY_OPERATE_FAIL;
    }
    return DLP_OK;
}

int32_t DlpPermissionClient::RegisterOpenDlpFileCallback(const std::shared_ptr<OpenDlpFileCallbackCustomize>& callback)
{
    bool sandboxFlag;
    if (CheckSandboxFlag(GetSelfTokenID(), sandboxFlag) != DLP_OK) {
        return DLP_SERVICE_ERROR_VALUE_INVALID;
    }
    if (sandboxFlag) {
        DLP_LOG_ERROR(LABEL, "Forbid called by a sandbox app");
        return DLP_SERVICE_ERROR_API_NOT_FOR_SANDBOX_ERROR;
    }
    if (callback == nullptr) {
        DLP_LOG_ERROR(LABEL, "callback is nullptr");
        return DLP_SERVICE_ERROR_VALUE_INVALID;
    }
    sptr<OpenDlpFileCallback> cb = nullptr;
    int32_t result = CreateOpenDlpFileCallback(callback, cb);
    if (result != DLP_OK) {
        return result;
    }
    std::lock_guard<std::mutex> lock(callbackMutex_);
    if (callbackMap_.size() >= MAX_CALLBACK_MAP_SIZE) {
        DLP_LOG_ERROR(LABEL, "the maximum number of callback has been reached");
        return DLP_SERVICE_ERROR_VALUE_INVALID;
    }
    auto goalCallback = callbackMap_.find(callback);
    if (goalCallback != callbackMap_.end()) {
        DLP_LOG_ERROR(LABEL, "already has the same callback");
        return DLP_SERVICE_ERROR_VALUE_INVALID;
    }
    auto proxy = GetProxy(true);
    if (proxy == nullptr) {
        DLP_LOG_ERROR(LABEL, "proxy is null");
        return DLP_SERVICE_ERROR_SERVICE_NOT_EXIST;
    }
    result = proxy->RegisterOpenDlpFileCallback(cb->AsObject());
    if (result != DLP_OK) {
        return result;
    }
    callbackMap_[callback] = cb;
    return DLP_OK;
}

int32_t DlpPermissionClient::UnRegisterOpenDlpFileCallback(
    const std::shared_ptr<OpenDlpFileCallbackCustomize>& callback)
{
    bool sandboxFlag;
    if (CheckSandboxFlag(GetSelfTokenID(), sandboxFlag) != DLP_OK) {
        return DLP_SERVICE_ERROR_VALUE_INVALID;
    }
    if (sandboxFlag) {
        DLP_LOG_ERROR(LABEL, "Forbid called by a sandbox app");
        return DLP_SERVICE_ERROR_API_NOT_FOR_SANDBOX_ERROR;
    }
    if (callback == nullptr) {
        DLP_LOG_ERROR(LABEL, "callback is nullptr");
        return DLP_SERVICE_ERROR_VALUE_INVALID;
    }
    std::lock_guard<std::mutex> lock(callbackMutex_);
    auto goalCallback = callbackMap_.find(callback);
    if (goalCallback == callbackMap_.end()) {
        DLP_LOG_ERROR(LABEL, "goalCallback already is not exist");
        return DLP_SERVICE_ERROR_VALUE_INVALID;
    }

    auto proxy = GetProxy(false);
    if (proxy == nullptr) {
        DLP_LOG_ERROR(LABEL, "proxy is null");
        return DLP_SERVICE_ERROR_SERVICE_NOT_EXIST;
    }

    int32_t result = proxy->UnRegisterOpenDlpFileCallback(goalCallback->second->AsObject());
    if (result == DLP_OK) {
        callbackMap_.erase(goalCallback);
    }
    return result;
}

int32_t DlpPermissionClient::GetDlpGatheringPolicy(bool& isGathering)
{
    auto proxy = GetProxy(false);
    if (proxy == nullptr) {
        DLP_LOG_ERROR(LABEL, "Proxy is null");
        return DLP_CALLBACK_SA_WORK_ABNORMAL;
    }

    return proxy->GetDlpGatheringPolicy(isGathering);
}

int32_t DlpPermissionClient::SetRetentionState(const std::vector<std::string>& docUriVec)
{
    bool sandboxFlag;
    if (CheckSandboxFlag(GetSelfTokenID(), sandboxFlag) != DLP_OK) {
        return DLP_SERVICE_ERROR_VALUE_INVALID;
    }
    if (!sandboxFlag) {
        DLP_LOG_ERROR(LABEL, "Forbid called by a non-sandbox app");
        return DLP_SERVICE_ERROR_API_ONLY_FOR_SANDBOX_ERROR;
    }
    auto proxy = GetProxy(false);
    if (proxy == nullptr) {
        DLP_LOG_INFO(LABEL, "Proxy is null");
        return DLP_CALLBACK_SA_WORK_ABNORMAL;
    }

    return proxy->SetRetentionState(docUriVec);
}

int32_t DlpPermissionClient::CancelRetentionState(const std::vector<std::string>& docUriVec)
{
    auto proxy = GetProxy(true);
    if (proxy == nullptr) {
        DLP_LOG_INFO(LABEL, "Proxy is null");
        return DLP_CALLBACK_SA_WORK_ABNORMAL;
    }

    return proxy->CancelRetentionState(docUriVec);
}

int32_t DlpPermissionClient::GetRetentionSandboxList(const std::string& bundleName,
    std::vector<RetentionSandBoxInfo>& retentionSandBoxInfoVec)
{
    bool sandboxFlag;
    if (CheckSandboxFlag(GetSelfTokenID(), sandboxFlag) != DLP_OK) {
        return DLP_SERVICE_ERROR_VALUE_INVALID;
    }
    if (sandboxFlag) {
        DLP_LOG_ERROR(LABEL, "Forbid called by a sandbox app");
        return DLP_SERVICE_ERROR_API_NOT_FOR_SANDBOX_ERROR;
    }
    auto proxy = GetProxy(true);
    if (proxy == nullptr) {
        DLP_LOG_INFO(LABEL, "Proxy is null");
        return DLP_CALLBACK_SA_WORK_ABNORMAL;
    }

    return proxy->GetRetentionSandboxList(bundleName, retentionSandBoxInfoVec);
}

int32_t DlpPermissionClient::ClearUnreservedSandbox()
{
    auto proxy = GetProxy(true);
    if (proxy == nullptr) {
        DLP_LOG_INFO(LABEL, "Proxy is null");
        return DLP_CALLBACK_SA_WORK_ABNORMAL;
    }

    return proxy->ClearUnreservedSandbox();
}

int32_t DlpPermissionClient::GetDLPFileVisitRecord(std::vector<VisitedDLPFileInfo>& infoVec)
{
    bool sandboxFlag;
    if (CheckSandboxFlag(GetSelfTokenID(), sandboxFlag) != DLP_OK) {
        return DLP_SERVICE_ERROR_VALUE_INVALID;
    }
    if (sandboxFlag) {
        DLP_LOG_ERROR(LABEL, "Forbid called by a sandbox app");
        return DLP_SERVICE_ERROR_API_NOT_FOR_SANDBOX_ERROR;
    }
    auto proxy = GetProxy(true);
    if (proxy == nullptr) {
        DLP_LOG_INFO(LABEL, "Proxy is null");
        return DLP_CALLBACK_SA_WORK_ABNORMAL;
    }

    return proxy->GetDLPFileVisitRecord(infoVec);
}

int32_t DlpPermissionClient::SetMDMPolicy(const std::vector<std::string>& appIdList)
{
    if (!IsFeatureProvidedWithDlp()) {
        DLP_LOG_WARN(LABEL, "dlp not enable.");
        return DLP_OK;
    }
    auto proxy = GetProxy(true);
    if (proxy == nullptr) {
        DLP_LOG_ERROR(LABEL, "Proxy is null");
        return DLP_CALLBACK_SA_WORK_ABNORMAL;
    }

    return proxy->SetMDMPolicy(appIdList);
}

int32_t DlpPermissionClient::GetMDMPolicy(std::vector<std::string>& appIdList)
{
    if (!IsFeatureProvidedWithDlp()) {
        DLP_LOG_WARN(LABEL, "dlp not enable.");
        return DLP_OK;
    }
    auto proxy = GetProxy(true);
    if (proxy == nullptr) {
        DLP_LOG_ERROR(LABEL, "Proxy is null");
        return DLP_CALLBACK_SA_WORK_ABNORMAL;
    }

    return proxy->GetMDMPolicy(appIdList);
}

int32_t DlpPermissionClient::RemoveMDMPolicy()
{
    if (!IsFeatureProvidedWithDlp()) {
        DLP_LOG_WARN(LABEL, "dlp not enable.");
        return DLP_OK;
    }
    auto proxy = GetProxy(true);
    if (proxy == nullptr) {
        DLP_LOG_ERROR(LABEL, "Proxy is null");
        return DLP_CALLBACK_SA_WORK_ABNORMAL;
    }

    return proxy->RemoveMDMPolicy();
}

int32_t DlpPermissionClient::SetSandboxAppConfig(const std::string& configInfo)
{
    auto proxy = GetProxy(true);
    if (proxy == nullptr) {
        DLP_LOG_ERROR(LABEL, "Proxy is null");
        return DLP_CALLBACK_SA_WORK_ABNORMAL;
    }
    return proxy->SetSandboxAppConfig(configInfo);
}

int32_t DlpPermissionClient::CleanSandboxAppConfig()
{
    auto proxy = GetProxy(true);
    if (proxy == nullptr) {
        DLP_LOG_ERROR(LABEL, "Proxy is null");
        return DLP_CALLBACK_SA_WORK_ABNORMAL;
    }
    return proxy->CleanSandboxAppConfig();
}

int32_t DlpPermissionClient::GetSandboxAppConfig(std::string& configInfo)
{
    auto proxy = GetProxy(true);
    if (proxy == nullptr) {
        DLP_LOG_ERROR(LABEL, "Proxy is null");
        return DLP_CALLBACK_SA_WORK_ABNORMAL;
    }
    return proxy->GetSandboxAppConfig(configInfo);
}

int32_t DlpPermissionClient::IsDLPFeatureProvided(bool& isProvideDLPFeature)
{
    auto proxy = GetProxy(true);
    if (proxy == nullptr) {
        DLP_LOG_ERROR(LABEL, "Proxy is null.");
        return DLP_SERVICE_ERROR_SERVICE_NOT_EXIST;
    }
    return proxy->IsDLPFeatureProvided(isProvideDLPFeature);
}

int32_t DlpPermissionClient::SetReadFlag(uint32_t uid)
{
    auto proxy = GetProxy(false);
    if (proxy == nullptr) {
        DLP_LOG_ERROR(LABEL, "Proxy is null");
        return DLP_CALLBACK_SA_WORK_ABNORMAL;
    }
    return proxy->SetReadFlag(uid);
}

int32_t DlpPermissionClient::SetDlpFeature(uint32_t dlpFeatureInfo, bool& statusSetInfo)
{
    auto proxy = GetProxy(true);
    if (proxy == nullptr) {
        DLP_LOG_ERROR(LABEL, "Proxy is null");
        return DLP_CALLBACK_SA_WORK_ABNORMAL;
    }
    return proxy->SetDlpFeature(dlpFeatureInfo, statusSetInfo);
}

int32_t DlpPermissionClient::SetEnterprisePolicy(const std::string& policy)
{
    auto proxy = GetProxy(true);
    if (proxy == nullptr) {
        DLP_LOG_ERROR(LABEL, "Proxy is null");
        return DLP_CALLBACK_SA_WORK_ABNORMAL;
    }
    return proxy->SetEnterprisePolicy(policy);
}

void DlpPermissionClient::GetDlpPermissionSa()
{
    auto sam = SystemAbilityManagerClient::GetInstance().GetSystemAbilityManager();
    if (sam == nullptr) {
        DLP_LOG_ERROR(LABEL, "GetSystemAbilityManager return null");
        return;
    }

    auto dlpPermissionSa = sam->GetSystemAbility(DLP_PERMISSION_SERVICE_SA_ID);
    if (dlpPermissionSa == nullptr) {
        DLP_LOG_ERROR(LABEL, "GetSystemAbility %{public}d is null", DLP_PERMISSION_SERVICE_SA_ID);
        return;
    }

    GetProxyFromRemoteObject(dlpPermissionSa);
}

void DlpPermissionClient::LoadDlpPermissionSa()
{
    DLP_LOG_INFO(LABEL, "start loadSystemAbility %{public}d.", DLP_PERMISSION_SERVICE_SA_ID);
    
    auto sam = SystemAbilityManagerClient::GetInstance().GetSystemAbilityManager();
    if (sam == nullptr) {
        DLP_LOG_ERROR(LABEL, "GetSystemAbilityManager return null");
        return;
    }

    auto dlpPermissionSa = sam->LoadSystemAbility(DLP_PERMISSION_SERVICE_SA_ID, DLP_PERMISSION_LOAD_SA_TIMEOUT_MS);
    if (dlpPermissionSa == nullptr) {
        DLP_LOG_ERROR(LABEL, "LoadSystemAbility %{public}d failed", DLP_PERMISSION_SERVICE_SA_ID);
        return;
    }
    GetProxyFromRemoteObject(dlpPermissionSa);
    DLP_LOG_INFO(LABEL, "LoadSystemAbility %{public}d success.", DLP_PERMISSION_SERVICE_SA_ID);
}

void DlpPermissionClient::OnRemoteDiedHandle()
{
    DLP_LOG_ERROR(LABEL, "Remote service died");
    std::unique_lock<std::mutex> lock(proxyMutex_);
    proxy_ = nullptr;
    serviceDeathObserver_ = nullptr;
}

void DlpPermissionClient::GetProxyFromRemoteObject(const sptr<IRemoteObject>& remoteObject)
{
    if (remoteObject == nullptr) {
        return;
    }

    sptr<DlpPermissionDeathRecipient> serviceDeathObserver = new (std::nothrow) DlpPermissionDeathRecipient();
    if (serviceDeathObserver == nullptr) {
        DLP_LOG_ERROR(LABEL, "Alloc service death observer fail");
        return;
    }

    if (!remoteObject->AddDeathRecipient(serviceDeathObserver)) {
        DLP_LOG_ERROR(LABEL, "Add service death observer fail");
        return;
    }

    auto proxy = iface_cast<IDlpPermissionService>(remoteObject);
    if (proxy == nullptr) {
        DLP_LOG_ERROR(LABEL, "iface_cast get null");
        return;
    }
    std::unique_lock<std::mutex> lock(proxyMutex_);
    proxy_ = proxy;
    serviceDeathObserver_ = serviceDeathObserver;
    DLP_LOG_INFO(LABEL, "GetSystemAbility %{public}d success", DLP_PERMISSION_SERVICE_SA_ID);
    return;
}

sptr<IDlpPermissionService> DlpPermissionClient::GetProxy(bool doLoadSa)
{
    {
        std::unique_lock<std::mutex> lock(proxyMutex_);
        if (proxy_ != nullptr) {
            return proxy_;
        }
    }
    if (doLoadSa) {
        LoadDlpPermissionSa();
    } else {
        GetDlpPermissionSa();
    }
    std::unique_lock<std::mutex> lock(proxyMutex_);
    return proxy_;
}

int32_t DlpPermissionClient::SetFileInfo(const std::string& uri, const FileInfo& fileInfo)
{
    auto proxy = GetProxy(true);
    if (proxy == nullptr) {
        DLP_LOG_ERROR(LABEL, "Proxy is null");
        return DLP_SERVICE_ERROR_SERVICE_NOT_EXIST;
    }
    return proxy->SetFileInfo(uri, fileInfo);
}

int32_t DlpPermissionClient::QueryOpenedEnterpriseDlpFiles(const std::string& label,
    std::vector<std::string>& resultUris)
{
    auto proxy = GetProxy(true);
    if (proxy == nullptr) {
        DLP_LOG_ERROR(LABEL, "Proxy is null");
        return DLP_SERVICE_ERROR_SERVICE_NOT_EXIST;
    }
    return proxy->QueryOpenedEnterpriseDlpFiles(label, resultUris);
}

int32_t DlpPermissionClient::CloseOpenedEnterpriseDlpFiles(const std::string& label)
{
    auto proxy = GetProxy(true);
    if (proxy == nullptr) {
        DLP_LOG_ERROR(LABEL, "Proxy is null");
        return DLP_SERVICE_ERROR_SERVICE_NOT_EXIST;
    }
    return proxy->CloseOpenedEnterpriseDlpFiles(label);
}

int32_t DlpPermissionClient::SetEnterpriseInfos(const EnterpriseInfo& enterpriseInfo)
{
    if (enterpriseInfo.dlpFileAccess > DLPFileAccess::ATOMIC_CONTROL ||
        enterpriseInfo.dlpFileAccess <= DLPFileAccess::NO_PERMISSION ||
        enterpriseInfo.uri.empty() || enterpriseInfo.fileId.empty() || enterpriseInfo.appIdentifier.empty()) {
        return DLP_SERVICE_ERROR_VALUE_INVALID;
    }
    auto proxy = GetProxy(true);
    if (proxy == nullptr) {
        DLP_LOG_ERROR(LABEL, "Proxy is null");
        return DLP_SERVICE_ERROR_SERVICE_NOT_EXIST;
    }
    return proxy->SetEnterpriseInfos(enterpriseInfo);
}

int32_t DlpPermissionClient::ReportInterfaceCall(const std::string& funcName, int32_t elapsedMs)
{
    if (funcName.empty()) {
        return DLP_SERVICE_ERROR_VALUE_INVALID;
    }
    // best effort: never load the SA for a statistic, drop it when the service is not running
    auto proxy = GetProxy(false);
    if (proxy == nullptr) {
        DLP_LOG_ERROR(LABEL, "Proxy is null");
        return DLP_SERVICE_ERROR_SERVICE_NOT_EXIST;
    }
    return proxy->ReportInterfaceCall(funcName, elapsedMs);
}
}  // namespace DlpPermission
}  // namespace Security
}  // namespace OHOS
