/*
 * Copyright (c) 2023-2026 Huawei Device Co., Ltd.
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

#include "napi_dlp_permission.h"
#include <functional>
#include <string>
#include "accesstoken_kit.h"
#include "application_context.h"
#include "dlp_fuse_helper.h"
#include "dlp_file_kits.h"
#include "dlp_permission.h"
#include "dlp_permission_log.h"
#include "dlp_permission_kit.h"
#include "dlp_file_manager.h"
#include "ipc_skeleton.h"
#include "js_native_api_types.h"
#include "napi_error_msg.h"
#include "napi/native_api.h"
#include "napi/native_node_api.h"
#include "napi_common.h"
#include "napi_dlp_permission_common.h"
#include "permission_policy.h"
#include "securec.h"
#include "tokenid_kit.h"
#include "token_setproc.h"
#include "napi_dlp_connection_plugin.h"
#include "napi_dlp_transparent_enc.h"

namespace OHOS {
namespace Security {
namespace DlpPermission {

using namespace OHOS::Security::DlpConnection;
namespace {
static constexpr OHOS::HiviewDFX::HiLogLabel LABEL = {LOG_CORE, SECURITY_DOMAIN_DLP_PERMISSION, "DlpPermissionNapi"};
const std::string PERMISSION_ACCESS_DLP_FILE = "ohos.permission.ACCESS_DLP_FILE";

// Core business calls of the async bindings below, taking the parsed async context.

void ExecuteAddDlpLinkFile(DlpLinkFileAsyncContext& asyncContext)
{
    DlpLinkManager* manager = DlpFuseHelper::GetDlpLinkManagerInstance();
    if (!manager) {
        DLP_LOG_ERROR(LABEL, "Get instance failed.");
        asyncContext.errCode = DLP_FUSE_ERROR_DLP_FILE_NULL;
        return;
    }
    asyncContext.errCode = manager->AddDlpLinkFile(asyncContext.dlpFileNative, asyncContext.linkFileName);
}

void ExecuteStopDlpLinkFile(DlpLinkFileAsyncContext& asyncContext)
{
    DlpLinkManager* manager = DlpFuseHelper::GetDlpLinkManagerInstance();
    if (!manager) {
        DLP_LOG_ERROR(LABEL, "Get instance failed.");
        asyncContext.errCode = DLP_FUSE_ERROR_DLP_FILE_NULL;
        return;
    }
    asyncContext.errCode = manager->StopDlpLinkFile(asyncContext.dlpFileNative);
}

void ExecuteRestartDlpLinkFile(DlpLinkFileAsyncContext& asyncContext)
{
    DlpLinkManager* manager = DlpFuseHelper::GetDlpLinkManagerInstance();
    if (!manager) {
        DLP_LOG_ERROR(LABEL, "Get instance failed.");
        asyncContext.errCode = DLP_FUSE_ERROR_DLP_FILE_NULL;
        return;
    }
    asyncContext.errCode = manager->RestartDlpLinkFile(asyncContext.dlpFileNative);
}

void ExecuteReplaceDlpLinkFile(DlpLinkFileAsyncContext& asyncContext)
{
    DlpLinkManager* manager = DlpFuseHelper::GetDlpLinkManagerInstance();
    if (!manager) {
        DLP_LOG_ERROR(LABEL, "Get instance failed.");
        asyncContext.errCode = DLP_FUSE_ERROR_DLP_FILE_NULL;
        return;
    }
    asyncContext.errCode = manager->ReplaceDlpLinkFile(asyncContext.dlpFileNative, asyncContext.linkFileName);
}

void ExecuteDeleteDlpLinkFile(DlpLinkFileAsyncContext& asyncContext)
{
    DlpLinkManager* manager = DlpFuseHelper::GetDlpLinkManagerInstance();
    if (!manager) {
        DLP_LOG_ERROR(LABEL, "Get instance failed.");
        asyncContext.errCode = DLP_FUSE_ERROR_DLP_FILE_NULL;
        return;
    }
    asyncContext.errCode = manager->DeleteDlpLinkFile(asyncContext.dlpFileNative);
}

void ExecuteRecoverDlpFile(RecoverDlpFileAsyncContext& asyncContext)
{
    asyncContext.errCode = DlpFileManager::GetInstance().RecoverDlpFile(
        asyncContext.dlpFileNative, asyncContext.plaintextFd);
}

void ExecuteCloseDlpFile(CloseDlpFileAsyncContext& asyncContext)
{
    asyncContext.errCode = DlpFileManager::GetInstance().CloseDlpFile(asyncContext.dlpFileNative);
}
}  // namespace

template<typename ContextT>
void NapiDlpPermission::AsyncWorkComplete(napi_env env, napi_status status, void* data)
{
    DLP_LOG_DEBUG(LABEL, "napi_create_async_work complete");
    auto asyncContext = reinterpret_cast<ContextT*>(data);
    if (asyncContext == nullptr) {
        DLP_LOG_ERROR(LABEL, "asyncContext is nullptr");
        return;
    }
    std::unique_ptr<ContextT> asyncContextPtr { asyncContext };
    napi_value resJs = nullptr;
    if (napi_get_undefined(env, &resJs) != napi_ok) {
        DLP_LOG_ERROR(LABEL, "napi_get_undefined failed");
        asyncContext->errCode = DLP_NAPI_ERROR_NATIVE_BINDING_FAIL;
    }
    ProcessCallbackOrPromise(env, asyncContext, resJs);
}

// Common skeleton of the async bindings below: runs the device, system app and optional permission
// checks, parses parameters, then creates and queues the async work. Only the core business call
// differs between the bindings, it is passed in as the Execute template parameter.
template<typename ContextT, void (*Execute)(ContextT&)>
napi_value NapiDlpPermission::StartAsyncWork(napi_env env, napi_callback_info cbInfo, bool checkPermission,
    const char* resourceName, const char* funcName,
    bool (*getParams)(const napi_env, const napi_callback_info, ContextT&))
{
    if (CheckDevice(env)) {
        return nullptr;
    }
    if (!IsSystemApp(env)) {
        return nullptr;
    }
    if (checkPermission && !CheckPermission(env, PERMISSION_ACCESS_DLP_FILE)) {
        return nullptr;
    }
    auto* asyncContext = new (std::nothrow) ContextT(env);
    if (asyncContext == nullptr) {
        DLP_LOG_ERROR(LABEL, "insufficient memory for asyncContext!");
        DlpNapiThrow(env, ERR_JS_SYSTEM_SERVICE_EXCEPTION, "The system ability works abnormally.");
        return nullptr;
    }
    std::unique_ptr<ContextT> asyncContextPtr { asyncContext };

    if (!getParams(env, cbInfo, *asyncContext)) {
        return nullptr;
    }

    napi_value result = nullptr;
    if (asyncContext->callbackRef == nullptr) {
        DLP_LOG_DEBUG(LABEL, "Create promise");
        NAPI_CALL(env, napi_create_promise(env, &asyncContext->deferred, &result));
    } else {
        DLP_LOG_DEBUG(LABEL, "Undefined the result parameter");
        NAPI_CALL(env, napi_get_undefined(env, &result));
    }

    napi_value resource = nullptr;
    NAPI_CALL(env, napi_create_string_utf8(env, resourceName, NAPI_AUTO_LENGTH, &resource));
    asyncContext->funcName = funcName;
    auto execute = [](napi_env env, void* data) {
        DLP_LOG_DEBUG(LABEL, "napi_create_async_work running");
        auto asyncContext = reinterpret_cast<ContextT*>(data);
        if (asyncContext == nullptr) {
            DLP_LOG_ERROR(LABEL, "asyncContext is nullptr");
            return;
        }
        Execute(*asyncContext);
    };
    NAPI_CALL(env, napi_create_async_work(env, nullptr, resource, execute, AsyncWorkComplete<ContextT>,
        static_cast<void*>(asyncContext), &(asyncContext->work)));
    NAPI_CALL(env, napi_queue_async_work(env, asyncContext->work));
    asyncContextPtr.release();
    return result;
}

napi_value NapiDlpPermission::AddDlpLinkFile(napi_env env, napi_callback_info cbInfo)
{
    return StartAsyncWork<DlpLinkFileAsyncContext, ExecuteAddDlpLinkFile>(env, cbInfo, true,
        "AddDlpLinkFile", "addDLPLinkFile", GetDlpLinkFileParams);
}

napi_value NapiDlpPermission::StopDlpLinkFile(napi_env env, napi_callback_info cbInfo)
{
    return StartAsyncWork<DlpLinkFileAsyncContext, ExecuteStopDlpLinkFile>(env, cbInfo, true,
        "StopDlpLinkFile", "stopFuseLink", GetLinkFileStatusParams);
}

napi_value NapiDlpPermission::RestartDlpLinkFile(napi_env env, napi_callback_info cbInfo)
{
    return StartAsyncWork<DlpLinkFileAsyncContext, ExecuteRestartDlpLinkFile>(env, cbInfo, true,
        "RestartDlpLinkFile", "resumeFuseLink", GetLinkFileStatusParams);
}

napi_value NapiDlpPermission::ReplaceDlpLinkFile(napi_env env, napi_callback_info cbInfo)
{
    return StartAsyncWork<DlpLinkFileAsyncContext, ExecuteReplaceDlpLinkFile>(env, cbInfo, true,
        "ReplaceDlpLinkFile", "replaceDLPLinkFile", GetDlpLinkFileParams);
}

napi_value NapiDlpPermission::DeleteDlpLinkFile(napi_env env, napi_callback_info cbInfo)
{
    return StartAsyncWork<DlpLinkFileAsyncContext, ExecuteDeleteDlpLinkFile>(env, cbInfo, true,
        "DeleteDlpLinkFile", "deleteDLPLinkFile", GetDlpLinkFileParams);
}

napi_value NapiDlpPermission::RecoverDlpFile(napi_env env, napi_callback_info cbInfo)
{
    return StartAsyncWork<RecoverDlpFileAsyncContext, ExecuteRecoverDlpFile>(env, cbInfo, true,
        "RecoverDlpFile", "recoverDLPFile", GetRecoverDlpFileParams);
}

napi_value NapiDlpPermission::CloseDlpFile(napi_env env, napi_callback_info cbInfo)
{
    return StartAsyncWork<CloseDlpFileAsyncContext, ExecuteCloseDlpFile>(env, cbInfo, false,
        "CloseDlpFile", "closeDLPFile", GetCloseDlpFileParams);
}

}  // namespace DlpPermission
}  // namespace Security
}  // namespace OHOS
