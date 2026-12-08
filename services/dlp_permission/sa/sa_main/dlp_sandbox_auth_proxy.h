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

#ifndef DLP_SANDBOX_AUTH_PROXY_H
#define DLP_SANDBOX_AUTH_PROXY_H

#include <cstdint>
#include "idlp_sandbox_auth_callback.h"
#include "iremote_proxy.h"
#include "nocopyable.h"

namespace OHOS {
namespace Security {
namespace DlpPermission {
class DlpSandboxAuthProxy : public IRemoteProxy<IDlpSandboxAuthCallback> {
public:
    DISALLOW_COPY_AND_MOVE(DlpSandboxAuthProxy);
    explicit DlpSandboxAuthProxy(const sptr<IRemoteObject>& object)
        : IRemoteProxy<IDlpSandboxAuthCallback>(object)
    {}
    ~DlpSandboxAuthProxy() override = default;

    void OnAuthResult(int32_t requestId, SandBoxExternalAuthorType authType, int32_t resultCode) override;

    int32_t SendRequest(uint32_t code, MessageParcel& data, MessageParcel& reply, MessageOption& option);

private:
    static inline BrokerDelegator<DlpSandboxAuthProxy> delegator_;
};
}  // namespace DlpPermission
}  // namespace Security
}  // namespace OHOS
#endif  // DLP_SANDBOX_AUTH_PROXY_H
