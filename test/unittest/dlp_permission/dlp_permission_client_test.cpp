/*
 * Copyright (c) 2023 Huawei Device Co., Ltd.
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#include "dlp_permission_client_test.h"
#include <cerrno>
#include <gtest/gtest.h>
#include <securec.h>
#include "dlp_permission.h"
#include "dlp_permission_log.h"
#include "dlp_permission_service_proxy.h"
#include "iremote_stub.h"

using namespace testing::ext;
using namespace OHOS;
using namespace OHOS::Security::DlpPermission;
using namespace std;

namespace {
static constexpr OHOS::HiviewDFX::HiLogLabel LABEL = {
    LOG_CORE, SECURITY_DOMAIN_DLP_PERMISSION, "DlpPermissionClientTest"};

class DlpTestRemoteObj : public IRemoteBroker {
public:
    DECLARE_INTERFACE_DESCRIPTOR(u"ohos.dlp.test");
};

sptr<IDlpPermissionService> CreateTestProxy()
{
    sptr<DlpTestRemoteObj> remote = new (std::nothrow) IRemoteStub<DlpTestRemoteObj>();
    if (remote == nullptr) {
        return nullptr;
    }
    return new (std::nothrow) DlpPermissionServiceProxy(remote->AsObject());
}

EnterpriseInfo MakeEnterpriseInfo(const std::string& uri, const std::string& fileId,
    DLPFileAccess dlpFileAccess, const std::string& classificationLabel, const std::string& appIdentifier)
{
    EnterpriseInfo info;
    info.uri = uri;
    info.fileId = fileId;
    info.dlpFileAccess = dlpFileAccess;
    info.classificationLabel = classificationLabel;
    info.appIdentifier = appIdentifier;
    return info;
}
}

void DlpPermissionClientTest::SetUpTestCase() {}

void DlpPermissionClientTest::TearDownTestCase() {}

void DlpPermissionClientTest::SetUp() {}

void DlpPermissionClientTest::TearDown() {}

/**
 * @tc.name: RegisterOpenDlpFileCallback001
 * @tc.desc: RegisterOpenDlpFileCallback test
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(DlpPermissionClientTest, RegisterOpenDlpFileCallback001, TestSize.Level0)
{
    DLP_LOG_INFO(LABEL, "RegisterOpenDlpFileCallback001");

    std::shared_ptr<OpenDlpFileCallbackCustomize> callback = nullptr;

    int32_t ret = DlpPermissionClient::GetInstance().RegisterOpenDlpFileCallback(callback);
    ASSERT_EQ(DLP_SERVICE_ERROR_VALUE_INVALID, ret);
}

/**
 * @tc.name: UnRegisterOpenDlpFileCallback001
 * @tc.desc: UnRegisterOpenDlpFileCallback test
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(DlpPermissionClientTest, UnRegisterOpenDlpFileCallback001, TestSize.Level0)
{
    DLP_LOG_INFO(LABEL, "UnRegisterOpenDlpFileCallback001");

    std::shared_ptr<OpenDlpFileCallbackCustomize> callback;

    int32_t ret = DlpPermissionClient::GetInstance().UnRegisterOpenDlpFileCallback(callback);
    ASSERT_EQ(DLP_SERVICE_ERROR_VALUE_INVALID, ret);
}

/**
 * @tc.name: GetRetentionSandboxList001
 * @tc.desc: GetRetentionSandboxList test
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(DlpPermissionClientTest, GetRetentionSandboxList001, TestSize.Level0)
{
    DLP_LOG_INFO(LABEL, "GetRetentionSandboxList001");

    std::string bundleName = "";
    std::vector<RetentionSandBoxInfo> retentionSandBoxInfoVec;

    int32_t ret = DlpPermissionClient::GetInstance().GetRetentionSandboxList(bundleName, retentionSandBoxInfoVec);
    ASSERT_EQ(DLP_SERVICE_ERROR_VALUE_INVALID, ret);
}

/**
 * @tc.name: GetDLPFileVisitRecord001
 * @tc.desc: GetDLPFileVisitRecord test
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(DlpPermissionClientTest, GetDLPFileVisitRecord001, TestSize.Level0)
{
    DLP_LOG_INFO(LABEL, "GetDLPFileVisitRecord001");

    std::vector<VisitedDLPFileInfo> infoVec;

    int32_t ret = DlpPermissionClient::GetInstance().GetDLPFileVisitRecord(infoVec);
    ASSERT_EQ(DLP_SERVICE_ERROR_VALUE_INVALID, ret);
}

/**
 * @tc.name: GetProxy001
 * @tc.desc: GetProxy test
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(DlpPermissionClientTest, GetProxy001, TestSize.Level0)
{
    DLP_LOG_INFO(LABEL, "GetProxy001");

    bool doLoadSa = false;

    sptr<IDlpPermissionService> service_ = DlpPermissionClient::GetInstance().GetProxy(doLoadSa);
    ASSERT_EQ(DlpPermissionClient::GetInstance().proxy_, service_);
    DlpPermissionClient::GetInstance().OnRemoteDiedHandle();
}

/**
 * @tc.name: GetProxyFromRemoteObject001
 * @tc.desc: GetProxyFromRemoteObject test
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(DlpPermissionClientTest, GetProxyFromRemoteObject001, TestSize.Level0)
{
    DLP_LOG_INFO(LABEL, "GetProxyFromRemoteObject001");

    sptr<IRemoteObject> remoteObject;
    DlpPermissionClient::GetInstance().GetProxyFromRemoteObject(remoteObject);
    ASSERT_EQ(nullptr, remoteObject);
}

/**
 * @tc.name: SetReadFlag001
 * @tc.desc: SetReadFlag test
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(DlpPermissionClientTest, SetReadFlag001, TestSize.Level0)
{
    DLP_LOG_INFO(LABEL, "SetReadFlag001");

    sptr<IRemoteObject> remoteObject;
    uint32_t uid = 0;
    int32_t ret = DlpPermissionClient::GetInstance().SetReadFlag(uid);
    ASSERT_TRUE(ret != DLP_CALLBACK_SA_WORK_ABNORMAL);
}

/**
 * @tc.name: SetDlpFeature001
 * @tc.desc: SetDlpFeature test
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(DlpPermissionClientTest, SetDlpFeature001, TestSize.Level0)
{
    DLP_LOG_INFO(LABEL, "SetDlpFeature001");
    uint32_t dlpFeatureInfo = 0;
    bool statusSetInfo;
    int32_t ret = DlpPermissionClient::GetInstance().SetDlpFeature(dlpFeatureInfo, statusSetInfo);
    ASSERT_TRUE(ret != DLP_CALLBACK_SA_WORK_ABNORMAL);
}

/**
 * @tc.name: SetDlpFeature002
 * @tc.desc: SetDlpFeature test
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(DlpPermissionClientTest, SetDlpFeature002, TestSize.Level0)
{
    DLP_LOG_INFO(LABEL, "SetDlpFeature002");
    uint32_t dlpFeatureInfo = 1;
    bool statusSetInfo;
    int32_t ret = DlpPermissionClient::GetInstance().SetDlpFeature(dlpFeatureInfo, statusSetInfo);
    ASSERT_TRUE(ret != DLP_CALLBACK_SA_WORK_ABNORMAL);
}

/* *
 * @tc.name: SetEnterprisePolicy001
 * @tc.desc: SetEnterprisePolicy.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(DlpPermissionClientTest, SetEnterprisePolicy001, TestSize.Level0)
{
    DLP_LOG_DEBUG(LABEL, "SetEnterprisePolicy001");
    std::string policy = "policy";
    int32_t ret = DlpPermissionClient::GetInstance().SetEnterprisePolicy(policy);
    ASSERT_TRUE(ret != DLP_CALLBACK_SA_WORK_ABNORMAL);
}

/* *
 * @tc.name: SetFileInfo001
 * @tc.desc: SetFileInfo.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(DlpPermissionClientTest, SetFileInfo001, TestSize.Level0)
{
    DLP_LOG_DEBUG(LABEL, "SetFileInfo001");
    FileInfo fileInfo;
    fileInfo.isNotOwnerAndReadOnce = true;
    std::string uri = "";
    int32_t ret = DlpPermissionClient::GetInstance().SetFileInfo(uri, fileInfo);
    ASSERT_EQ(ret, DLP_SERVICE_ERROR_PERMISSION_DENY);
    uri = "uri";
    fileInfo.isNotOwnerAndReadOnce = false;
    ret = DlpPermissionClient::GetInstance().SetFileInfo(uri, fileInfo);
    ASSERT_EQ(ret, DLP_SERVICE_ERROR_PERMISSION_DENY);
}

/**
 * @tc.name: SetEnterpriseInfos001
 * @tc.desc: SetEnterpriseInfos invalid param test
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(DlpPermissionClientTest, SetEnterpriseInfos001, TestSize.Level0)
{
    DLP_LOG_INFO(LABEL, "SetEnterpriseInfos001");

    int32_t ret = DlpPermissionClient::GetInstance().SetEnterpriseInfos(
        MakeEnterpriseInfo("", "file_id", DLPFileAccess::READ_ONLY, "label", "appId"));
    ASSERT_EQ(DLP_SERVICE_ERROR_VALUE_INVALID, ret);

    ret = DlpPermissionClient::GetInstance().SetEnterpriseInfos(
        MakeEnterpriseInfo("uri", "", DLPFileAccess::READ_ONLY, "label", "appId"));
    ASSERT_EQ(DLP_SERVICE_ERROR_VALUE_INVALID, ret);

    ret = DlpPermissionClient::GetInstance().SetEnterpriseInfos(
        MakeEnterpriseInfo("uri", "file_id", DLPFileAccess::NO_PERMISSION, "label", "appId"));
    ASSERT_EQ(DLP_SERVICE_ERROR_VALUE_INVALID, ret);

    ret = DlpPermissionClient::GetInstance().SetEnterpriseInfos(
        MakeEnterpriseInfo("uri", "file_id", static_cast<DLPFileAccess>(5), "label", "appId"));
    ASSERT_EQ(DLP_SERVICE_ERROR_VALUE_INVALID, ret);

    ret = DlpPermissionClient::GetInstance().SetEnterpriseInfos(
        MakeEnterpriseInfo("uri", "file_id", DLPFileAccess::READ_ONLY, "label", ""));
    ASSERT_EQ(DLP_SERVICE_ERROR_VALUE_INVALID, ret);
}

/**
 * @tc.name: SetEnterpriseInfos002
 * @tc.desc: SetEnterpriseInfos proxy available test
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(DlpPermissionClientTest, SetEnterpriseInfos002, TestSize.Level0)
{
    DLP_LOG_INFO(LABEL, "SetEnterpriseInfos002");

    auto& client = DlpPermissionClient::GetInstance();
    auto proxy = client.proxy_;
    client.proxy_ = CreateTestProxy();
    ASSERT_NE(nullptr, client.proxy_);

    int32_t ret = client.SetEnterpriseInfos(
        MakeEnterpriseInfo("uri", "file_id", DLPFileAccess::READ_ONLY, "label", "appId"));
    ASSERT_NE(DLP_SERVICE_ERROR_SERVICE_NOT_EXIST, ret);

    client.proxy_ = proxy;
}

/**
 * @tc.name: RemoveMDMPolicy001
 * @tc.desc: Test RemoveMDMPolicy with proxy available
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(DlpPermissionClientTest, RemoveMDMPolicy001, TestSize.Level1)
{
    DLP_LOG_INFO(LABEL, "RemoveMDMPolicy001");
    auto& client = DlpPermissionClient::GetInstance();
    int32_t ret = client.RemoveMDMPolicy();
    ASSERT_TRUE(ret != DLP_CALLBACK_SA_WORK_ABNORMAL);
}
 
/**
 * @tc.name: SetMDMPolicy001
 * @tc.desc: Test SetMDMPolicy with proxy available
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(DlpPermissionClientTest, SetMDMPolicy001, TestSize.Level1)
{
    DLP_LOG_INFO(LABEL, "SetMDMPolicy001");
    auto& client = DlpPermissionClient::GetInstance();
    int32_t ret = client.SetMDMPolicy({"test"});
    ASSERT_TRUE(ret != DLP_CALLBACK_SA_WORK_ABNORMAL);
}
 
/**
 * @tc.name: GetMDMPolicy001
 * @tc.desc: Test GetMDMPolicy with proxy available
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(DlpPermissionClientTest, GetMDMPolicy001, TestSize.Level1)
{
    DLP_LOG_INFO(LABEL, "GetMDMPolicy001");
    auto& client = DlpPermissionClient::GetInstance();
    std::vector<std::string> policy;
    int32_t ret = client.GetMDMPolicy(policy);
    ASSERT_TRUE(ret != DLP_CALLBACK_SA_WORK_ABNORMAL);
}
 
/**
 * @tc.name: GetDlpSupportFileType001
 * @tc.desc: Test GetDlpSupportFileType with proxy available
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(DlpPermissionClientTest, GetDlpSupportFileType001, TestSize.Level1)
{
    DLP_LOG_INFO(LABEL, "GetDlpSupportFileType001");
    auto& client = DlpPermissionClient::GetInstance();
    std::vector<std::string> types;
    int32_t ret = client.GetDlpSupportFileType(types);
    ASSERT_TRUE(ret != DLP_CALLBACK_SA_WORK_ABNORMAL);
}
 
/**
 * @tc.name: GetDlpGatheringPolicy001
 * @tc.desc: Test GetDlpGatheringPolicy with proxy available
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(DlpPermissionClientTest, GetDlpGatheringPolicy001, TestSize.Level1)
{
    DLP_LOG_INFO(LABEL, "GetDlpGatheringPolicy001");
    auto& client = DlpPermissionClient::GetInstance();
    bool isGathering = false;
    int32_t ret = client.GetDlpGatheringPolicy(isGathering);
    ASSERT_TRUE(ret != DLP_CALLBACK_SA_WORK_ABNORMAL);
}

/**
 * @tc.name: ReportInterfaceCall001
 * @tc.desc: Test ReportInterfaceCall with empty funcName returns invalid error.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(DlpPermissionClientTest, ReportInterfaceCall001, TestSize.Level1)
{
    DLP_LOG_INFO(LABEL, "ReportInterfaceCall001");
    auto& client = DlpPermissionClient::GetInstance();
    int32_t ret = client.ReportInterfaceCall("", 100);
    EXPECT_EQ(ret, DLP_SERVICE_ERROR_VALUE_INVALID);
}

/**
 * @tc.name: ReportInterfaceCall002
 * @tc.desc: Test ReportInterfaceCall with valid funcName (proxy may be null in test, expect error or OK).
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(DlpPermissionClientTest, ReportInterfaceCall002, TestSize.Level1)
{
    DLP_LOG_INFO(LABEL, "ReportInterfaceCall002");
    auto& client = DlpPermissionClient::GetInstance();
    int32_t ret = client.ReportInterfaceCall("generateDlpFileForEnterprise", 100);
    // Proxy may be null in test context, so expect either OK or service not exist
    EXPECT_TRUE(ret == DLP_OK || ret == DLP_SERVICE_ERROR_SERVICE_NOT_EXIST);
}

/**
 * @tc.name: ReportInterfaceCall003
 * @tc.desc: Test ReportInterfaceCall with non-whitelisted funcName (client doesn't filter, service does).
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(DlpPermissionClientTest, ReportInterfaceCall003, TestSize.Level1)
{
    DLP_LOG_INFO(LABEL, "ReportInterfaceCall003");
    auto& client = DlpPermissionClient::GetInstance();
    int32_t ret = client.ReportInterfaceCall("unknownFunction", 50);
    EXPECT_TRUE(ret == DLP_OK || ret == DLP_SERVICE_ERROR_SERVICE_NOT_EXIST);
}