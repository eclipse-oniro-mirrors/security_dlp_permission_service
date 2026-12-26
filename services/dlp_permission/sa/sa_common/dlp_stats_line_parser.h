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

#ifndef SERVICES_DLP_PERMISSION_SA_SA_COMMON_DLP_STATS_LINE_PARSER_H
#define SERVICES_DLP_PERMISSION_SA_SA_COMMON_DLP_STATS_LINE_PARSER_H

#include <algorithm>
#include <cctype>
#include <cstdint>
#include <set>
#include <sstream>
#include <string>
#include <vector>

namespace OHOS {
namespace Security {
namespace DlpPermission {
namespace DlpStatsLineParser {

constexpr size_t MAX_INTEGER_DIGITS = 18;
constexpr size_t MAX_NAME_LENGTH = 256;
constexpr int64_t MAX_STATS_FILE_SIZE = 1024 * 1024;
constexpr int DECIMAL_BASE = 10;
constexpr int ASCII_DIGIT_ZERO = static_cast<int>('0');

const char FIELD_SEPARATOR = '|';
const char CALLER_SEPARATOR = ',';

const std::set<std::string> REPORTED_FUNC_NAMES = {
    "generateDlpFileForEnterprise",
    "decryptDlpFile",
    "queryDlpPolicy",
    "queryOpenedEnterpriseDlpFiles",
    "closeOpenedEnterpriseDlpFiles",
    "setEnterprisePolicy",
    "setControlledAppLists",
    "getControlledAppLists",
    "processPluginCommand",
};

inline bool IsReportedFuncName(const std::string& funcName)
{
    return funcName.size() <= MAX_NAME_LENGTH &&
        REPORTED_FUNC_NAMES.find(funcName) != REPORTED_FUNC_NAMES.end();
}

inline bool IsNonNegativeInteger(const std::string& str)
{
    if (str.empty() || str.size() > MAX_INTEGER_DIGITS) {
        return false;
    }
    return std::all_of(str.begin(), str.end(), [](unsigned char c) { return std::isdigit(c) != 0; });
}

inline bool ExtractCallers(const std::string& callersStr, std::vector<std::string>& callerNames)
{
    std::istringstream callersStream(callersStr);
    std::string caller;
    while (std::getline(callersStream, caller, CALLER_SEPARATOR)) {
        if (!caller.empty() && caller.size() <= MAX_NAME_LENGTH) {
            callerNames.push_back(caller);
        }
    }
    return !callerNames.empty();
}

inline int64_t StringToInt64(const std::string& str)
{
    int64_t result = 0;
    for (size_t i = 0; i < str.size(); ++i) {
        result = result * DECIMAL_BASE + static_cast<int64_t>(str[i] - ASCII_DIGIT_ZERO);
    }
    return result;
}

inline bool ParseStatsFields(const std::string& line, std::string& funcName,
    std::string& countStr, std::string& timeStr, std::string& callersStr)
{
    std::istringstream stream(line);
    return std::getline(stream, funcName, FIELD_SEPARATOR) && !funcName.empty() &&
        funcName.size() <= MAX_NAME_LENGTH &&
        std::getline(stream, countStr, FIELD_SEPARATOR) && IsNonNegativeInteger(countStr) &&
        std::getline(stream, timeStr, FIELD_SEPARATOR) && IsNonNegativeInteger(timeStr) &&
        std::getline(stream, callersStr);
}

inline bool ParseStatsLine(const std::string& line, std::string& funcName, int64_t& callCount,
    int64_t& totalExecutionTime, std::vector<std::string>& callerNames)
{
    std::string countStr;
    std::string timeStr;
    std::string callersStr;
    if (!ParseStatsFields(line, funcName, countStr, timeStr, callersStr) ||
        !ExtractCallers(callersStr, callerNames)) {
        return false;
    }
    callCount = StringToInt64(countStr);
    totalExecutionTime = StringToInt64(timeStr);
    return true;
}

}  // namespace DlpStatsLineParser
}  // namespace DlpPermission
}  // namespace Security
}  // namespace OHOS
#endif  // SERVICES_DLP_PERMISSION_SA_SA_COMMON_DLP_STATS_LINE_PARSER_H
