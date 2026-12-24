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

#ifndef NAPI_DFX_CALL_SCOPE_H
#define NAPI_DFX_CALL_SCOPE_H

#include <chrono>
#include <string>

namespace OHOS {
namespace Security {
namespace DlpPermission {
// RAII helper for the async work of the reported interfaces that are executed locally in the
// caller process (local kit and plugin interfaces): measures the execution time of the async work
// and forwards one INTERFACE_CALL statistic to the dlp_permission_service process on destruction,
// where the statistics are aggregated and reported. Reporting is best effort: the statistic is
// dropped when the service is unavailable.
class NapiDfxCallScope {
public:
    explicit NapiDfxCallScope(std::string funcName);
    ~NapiDfxCallScope();
    NapiDfxCallScope(const NapiDfxCallScope&) = delete;
    NapiDfxCallScope& operator=(const NapiDfxCallScope&) = delete;

private:
    std::string funcName_;
    std::chrono::steady_clock::time_point startTime_;
};
}  // namespace DlpPermission
}  // namespace Security
}  // namespace OHOS
#endif  // NAPI_DFX_CALL_SCOPE_H
