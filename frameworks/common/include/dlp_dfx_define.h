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

#ifndef FRAMEWORKS_DFX_DLP_DFX_DEFINE_H
#define FRAMEWORKS_DFX_DLP_DFX_DEFINE_H

namespace OHOS {
namespace Security {
namespace DlpPermission {
// Interface calling statistic event, STATISTIC type
constexpr char EVENT_INTERFACE_CALL[] = "INTERFACE_CALL";
constexpr char PARAM_CALLER_NAME[] = "CALLER_NAME";
constexpr char PARAM_FUNC_NAME[] = "FUNC_NAME";
constexpr char PARAM_CALL_COUNT[] = "CALL_COUNT";
constexpr char PARAM_TOTAL_EXECUTION_TIME[] = "TOTAL_EXECUTION_TIME";

// Interface fault event, FAULT type
constexpr char EVENT_INTERFACE_FAULT[] = "INTERFACE_FAULT";
constexpr char PARAM_MODULE_NAME[] = "MODULE_NAME";
constexpr char PARAM_APP_VERSION_ID[] = "APP_VERSION_ID";
constexpr char PARAM_OS_ACCOUNT_ID[] = "OS_ACCOUNT_ID";
constexpr char PARAM_ERROR_CODE[] = "ERROR_CODE";
constexpr char PARAM_FAULT_INFO[] = "FAULT_INFO";

// Caller bundle name used when the caller cannot be identified
constexpr char UNKNOWN_CALLER_NAME[] = "unknown";

// Version of the DLP kit, keep it consistent with the "version" field of bundle.json
constexpr char DLP_KIT_VERSION[] = "3.1.0";

// NAPI module name of the reporting module, defined by each napi target in BUILD.gn
#ifndef DLP_NAPI_MODULE_NAME
#define DLP_NAPI_MODULE_NAME "dlpPermission"
#endif
}  // namespace DlpPermission
}  // namespace Security
}  // namespace OHOS
#endif /*  FRAMEWORKS_DFX_DLP_DFX_DEFINE_H */
