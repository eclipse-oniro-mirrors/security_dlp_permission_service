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

#ifndef INTERFACES_KITS_NAPI_COMMON_INCLUDE_DLP_NAPI_REPORTER_H
#define INTERFACES_KITS_NAPI_COMMON_INCLUDE_DLP_NAPI_REPORTER_H

#include <cstdint>
#include <string>

namespace OHOS {
namespace Security {
namespace DlpPermission {
// Reporter of the INTERFACE_FAULT fault event defined in hisysevent.yaml.
// INTERFACE_FAULT is reported immediately when a napi interface returns an error.
// The INTERFACE_CALL statistic event is no longer reported here: it is aggregated and reported by
// the dlp_permission_service process (see DlpServiceReporter on the service side), so that
// reporting no longer follows the lifecycle of the caller process.
class DlpNapiReporter {
public:
    static DlpNapiReporter& GetInstance();

    // Report an interface fault event immediately.
    void ReportInterfaceFault(const std::string& funcName, int32_t errCode, const std::string& faultInfo);

private:
    struct CallerInfo {
        std::string bundleName;
        int64_t osAccountId = -1;  // -1 means unknown
    };

    DlpNapiReporter();
    ~DlpNapiReporter();
    DlpNapiReporter(const DlpNapiReporter&) = delete;
    DlpNapiReporter& operator=(const DlpNapiReporter&) = delete;

    const CallerInfo& GetCallerInfo();
};

// RAII helper for synchronous napi interfaces: report INTERFACE_FAULT on destruction if SetFault
// has been called with a non-zero error code.
class DlpNapiCallScope {
public:
    explicit DlpNapiCallScope(std::string funcName);
    ~DlpNapiCallScope();
    DlpNapiCallScope(const DlpNapiCallScope&) = delete;
    DlpNapiCallScope& operator=(const DlpNapiCallScope&) = delete;

    void SetFault(int32_t errCode, const std::string& faultInfo);

private:
    std::string funcName_;
    int32_t errCode_ = 0;
    std::string faultInfo_;
};
}  // namespace DlpPermission
}  // namespace Security
}  // namespace OHOS
#endif  // INTERFACES_KITS_NAPI_COMMON_INCLUDE_DLP_NAPI_REPORTER_H
