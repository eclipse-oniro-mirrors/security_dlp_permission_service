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

#ifndef SERVICES_DLP_PERMISSION_SA_SA_COMMON_DLP_SERVICE_REPORTER_H
#define SERVICES_DLP_PERMISSION_SA_SA_COMMON_DLP_SERVICE_REPORTER_H

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <mutex>
#include <set>
#include <string>
#include <thread>
#include <unordered_map>
#include <vector>

namespace OHOS {
namespace Security {
namespace DlpPermission {
// Reporter of the INTERFACE_CALL statistic event defined in hisysevent.yaml, running in the
// dlp_permission_service process so that reporting no longer follows the lifecycle of the caller
// processes. Only the enterprise and plugin interfaces listed in REPORTED_FUNC_NAMES are tracked:
// records are aggregated by FUNC_NAME in memory, with the distinct caller bundle names collected
// into the CALLER_NAME array, and flushed to HiSysEvent every hour (periodic reporting), one event
// per func. Interfaces handled by the service report through the DlpServiceCallScope helper, while
// interfaces executed locally in caller processes report through the ReportInterfaceCall IPC method
// of DlpPermissionService, so their statistics also land here.
// The cache is persisted under the el1 directory of the service, so un-flushed statistics survive
// service restarts, and statistics persisted before the previous flush interval are reported at
// the next invocation.
class DlpServiceReporter {
public:
    static DlpServiceReporter& GetInstance();

    // Record one invocation of a reported interface, elapsedMs is the execution time in milliseconds.
    // funcNames outside REPORTED_FUNC_NAMES are dropped, and the caller bundle name is resolved from
    // the IPC calling token, so this must be called in the context of the caller, either in a service
    // method or in the ReportInterfaceCall stub.
    void ReportInterfaceCall(const std::string& funcName, int64_t elapsedMs);

private:
    struct CallStat {
        int64_t callCount = 0;
        int64_t totalExecutionTime = 0;  // milliseconds
        std::set<std::string> callerNames;  // distinct caller bundle names, capped by maxCallerCount
    };
    using StatsMap = std::unordered_map<std::string, CallStat>;

    DlpServiceReporter();
    ~DlpServiceReporter();
    DlpServiceReporter(const DlpServiceReporter&) = delete;
    DlpServiceReporter& operator=(const DlpServiceReporter&) = delete;

    std::string GetCallerBundleName();
    void EnsureFlushThread();
    void FlushThread();
    void FlushStatistics();

    // Load statistics persisted by previous processes and merge them into pendingStats_, returns true when
    // stale statistics were loaded and should be reported at once. File reading and parsing are done outside
    // statMutex_; only the final merge is done under the lock.
    bool LoadPersistedStats();

    // Persist pendingStats_ under the el1 directory of the service, skipped when the persisted statistics
    // have not been loaded yet, so data of previous processes is never overwritten by mistake.
    void PersistStats();

    // Merge stat into pendingStats_, statMutex_ must be held by the caller.
    void MergeStat(const std::string& funcName, const CallStat& stat);

    // Wake the flush thread up, flushNow requests an immediate flush and persistNow a persist operation.
    void RequestWakeup(bool flushNow, bool persistNow);

    // INTERFACE_CALL is reported every hour
    static constexpr int64_t flushIntervalSeconds = 60 * 60;
    // Max item count of the CALLER_NAME array defined in hisysevent.yaml
    static constexpr size_t maxCallerCount = 30;
    // Minimal interval between two cache persist requests
    static constexpr int64_t persistDebounceMs = 5 * 1000;

    std::mutex statMutex_;
    StatsMap pendingStats_;
    bool statsLoaded_ = false;  // whether statistics persisted by previous processes have been loaded
    int64_t lastPersistTimeMs_ = 0;  // steady clock time of the last persist request, 0 means never requested

    std::mutex threadMutex_;
    std::condition_variable flushCv_;
    std::thread flushThread_;
    std::atomic<bool> running_ { false };
    bool flushNow_ = false;  // guarded by threadMutex_
    bool persistNow_ = false;  // guarded by threadMutex_
};

// RAII helper for service methods handling a reported interface: measures the execution time of
// the method and records one INTERFACE_CALL statistic on destruction. The caller is resolved from
// the IPC context, so instances must stay inside the service method scope.
class DlpServiceCallScope {
public:
    explicit DlpServiceCallScope(std::string funcName);
    ~DlpServiceCallScope();
    DlpServiceCallScope(const DlpServiceCallScope&) = delete;
    DlpServiceCallScope& operator=(const DlpServiceCallScope&) = delete;

private:
    std::string funcName_;
    std::chrono::steady_clock::time_point startTime_;
};
}  // namespace DlpPermission
}  // namespace Security
}  // namespace OHOS
#endif  // SERVICES_DLP_PERMISSION_SA_SA_COMMON_DLP_SERVICE_REPORTER_H
