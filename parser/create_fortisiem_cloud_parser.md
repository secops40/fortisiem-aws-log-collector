---
name: create-fortisiem-cloud-parser
description: Create, validate, and review custom FortiSIEM XML Event Parsers for public cloud log sources across AWS (S3/syslog), GCP (Pub/Sub), and Azure (Event Hub/Monitor), including CloudTrail, WAF, Network Firewall, Route 53 DNS, VPC Flow Logs, GCP Cloud Audit Logs, Cloud IDS, Cloud NGFW, Cloud Armor, and SCC Findings. Use when the user asks to write, generate, debug, or review a FortiSIEM XML parser from public cloud sample logs.
---
# Create FortiSIEM Cloud Parser

Generate production-ready FortiSIEM custom XML event parsers for public cloud logs (AWS, GCP, Azure) ingested through S3, Pub/Sub, Event Hub, or syslog pipelines, strictly adhering to FortiSIEM 7.6.1 Parser Specification, built-in patterns, and built-in functions.

## Global Rule — Backward Compatibility & Minimal Change (CRITICAL)

- For new parsers, follow all normalization and naming standards in this SKILL, except where verified native rule compatibility requires a documented exception.
- For existing parsers, preserve existing `eventType` names, `status` mappings, and parsing behavior unless the user explicitly authorizes a change.
- Native rule compatibility and backward compatibility take precedence over normalization standards. Do not add new execution-outcome suffixes merely to represent success, failure, or dry-run.
- Only modify the explicitly requested scope. Report unrelated issues and compatibility risks as recommendations; do not silently fix them. Verify changes against the original using a unified diff.
- This global rule takes precedence over subsequent rules, including the self-verification checklist. For newly developed parsers and explicitly authorized dry-run fixes, confirmed dry-run MUST set `status=dry-run` regardless of execution outcome, without changing existing `eventType` classification.

## When to Use

- The user provides a public cloud log sample (e.g., AWS `AWS_S3_WAF`, `AWS_S3_FIREWALL`, `AWS_S3_LOG_DNS`, `AWS_S3_LOG_CLOUDTRAIL`; GCP `GCP_AUDIT_LOG` / `GOOGLE_Pub_Sub`, Cloud IDS, Cloud NGFW, Cloud Armor, SCC Finding; Azure Activity / Diagnostic logs) and asks to create a FortiSIEM parser.
- The user wants to debug, optimize, or validate a FortiSIEM XML parser failing validation, timestamp normalization, or attribute mapping.
- The user asks how many `eventType` values a FortiSIEM parser will generate.

## Core Parser Architecture & Rules

### 1. XML Structure & Tag Integrity (Web UI Ready)

- **Omit Outer Wrapper Tags**: Omit `<eventParser>` and `<deviceType>` wrapper tags because FortiSIEM Web UI generates them automatically. Provide only:
  - `<eventFormatRecognizer>`
  - `<patternDefinitions>` (only if custom patterns are actually referenced)
  - `<parsingInstructions>`
- **Strict XML Tag Matching (ZERO TOLERANCE)**: Every `<setEventAttribute ...>` tag MUST close with `</setEventAttribute>`. **NEVER** write `</setAttribute>` — FortiSIEM immediately rejects it with `Opening and ending tag mismatch`.
- **No Nested `<when>` Inside `<case>` (ZERO TOLERANCE)**: NEVER place a `<when>` inside a `<case>` block. FortiSIEM Web UI Validate rejects this structure with `parsing error: setEventAttribute;`. Move conditional logic outside the `<case>` and use a flat `<choose>...<otherwise/></choose>` structure instead.
- **No Unescaped Double Quotes in Double-Quoted XML Attribute Values (ZERO TOLERANCE)**: NEVER include a literal unescaped `"` inside a double-quoted XML attribute value. For regex patterns requiring a literal double quote, use the hexadecimal escape `\x22`. For example, replace the regex character class in `replaceStringByRegex(..., "[\[\]"]", "")` with `replaceStringByRegex(..., "[\[\]\x22]", "")`.

### 2. Header + JSON Body Extraction

Always inspect the sample log or existing parser first to match the exact collector prefix before extracting the JSON body into `_body`:

- **AWS S3 (`PREFIX:phCustId=...,msg={...}`)**:
  ```xml
  <collectFieldsByRegex src="$_rawmsg">
      <regex><![CDATA[^<PREFIX>:phCustId=<_custId:gPatInt>,reptDevIpAddr=<reptDevIpAddr:gPatIpAddr>,reptDevName=<reptDevName:gPatStrComma>,msg=<_body:gPatMesgBody>]]></regex>
  </collectFieldsByRegex>
  ```
- **GCP Pub/Sub (`<phCustId> <reptDevIpAddr> <reptDevName> GCP_AUDIT_LOG [GOOGLE_Pub_Sub] {...}`)**:
  ```xml
  <collectFieldsByRegex src="$_rawmsg">
      <regex><![CDATA[<phCustId:gPatInt>\s+<reptDevIpAddr:gPatStr>\s+<reptDevName:gPatStr>\s+GCP_AUDIT_LOG\s+(?:GOOGLE_Pub_Sub\s+)?<_body:gPatMesgBody>]]></regex>
  </collectFieldsByRegex>
  ```
- **Azure Event Hub / Generic Syslog JSON**: Match the exact prefix fields (`phCustId`, `reptDevIpAddr`, `reptDevName`) from the user's sample log and capture the trailing JSON payload into `<_body:gPatMesgBody>`.

### 3. Strict Regex & Pattern Rules (Critical)

- **No Inline Regex in Capture Groups**: Inside `<regex>`, `<attrName:patternName>` MUST reference either a built-in pattern (`gPatInt`, `gPatIpAddr`, `gPatStr`, `gPatStrComma`, `gPatStrDQ`, `gPatMesgBody`, `gPatYear`, `gPatMon`, `gPatMonNum`, `gPatDay`, `gPatTime`, `gPatTimeZone`) or a pattern explicitly defined in `<patternDefinitions>`. Writing inline character classes like `<awsRegion:[a-z]+-[a-z]+-\d+>` causes immediate validation failure (`parsing error: collectFieldsByRegex`).
- **No Unused Patterns**: Do not declare patterns in `<patternDefinitions>` unless they are referenced inside `<parsingInstructions>`.
- **Always Wrap `<collectFieldsByRegex>` in `<switch><case>...</case><default/></switch>`**: Never leave a bare `<collectFieldsByRegex>` outside `<switch>`; if a log has a variant format that does not match the regex, an unwrapped `<collectFieldsByRegex>` immediately aborts the event (`Failed to execute node: collectFieldsByRegex`).
- **Anonymous Captures**: Use `<:patternName>` when matching delimiters or suffixes that do not need to be stored in an attribute.

### 4. Mandatory Timestamp Normalization (`deviceTime`)

**Every generated cloud parser MUST explicitly extract and populate `deviceTime` (and `eventTime`).** Never omit `deviceTime` or fall back to collector receipt time (`phRecvTime`). Verify the timestamp format in the sample log and use the exact FortiSIEM 7.6.1 built-in conversion method:

- **13-digit Unix Epoch (milliseconds)** (e.g., AWS WAF `timestamp`):
  - **NEVER** pass single Epoch values (10-digit or 13-digit) to `toDateTime()` — `toDateTime()` does NOT accept single Epoch arguments and throws `PH_PARSER_WRONG_PARAMETER` (`getTimeSecIntValue`).
  - Extract the raw millisecond field into `_eventTime`, parse it as an integer via `<regex><![CDATA[^<_timestamp:gPatInt>$]]></regex>`, convert milliseconds to seconds with `divide($_timestamp, 1000)` into `eventTime`, and copy to `deviceTime`:
    ```xml
    <when test="exist _eventTime">
        <switch>
            <case>
                <collectFieldsByRegex src="$_eventTime">
                    <regex><![CDATA[^<_timestamp:gPatInt>$]]></regex>
                </collectFieldsByRegex>
                <setEventAttribute attr="eventTime">divide($_timestamp, 1000)</setEventAttribute>
                <setEventAttribute attr="deviceTime">$eventTime</setEventAttribute>
            </case>
            <default/>
        </switch>
    </when>
    ```
- **10-digit Unix Epoch (seconds)** (e.g., VPC Flow Logs `start` / `end`):
  - Parse via `<regex><![CDATA[^<_timestamp:gPatInt>$]]></regex>` and assign directly to `eventTime` and `deviceTime` (`<setEventAttribute attr="deviceTime">$_timestamp</setEventAttribute>`). Do NOT call `toDateTime($_timestamp)`.
- **ISO 8601 / RFC 3339 UTC (`YYYY-MM-DDTHH:MM:SS[.fff]Z` or offset)** (e.g., AWS CloudTrail `eventTime`, GuardDuty `updatedAt`, GCP `LogEntry.timestamp`, Cloud IDS `alert_time`, Cloud NGFW `detectionTime`, SCC `finding.eventTime`, Azure `time`):
  - Always prefer ISO 8601 strings over Epoch fields when both exist in the log.
  - **ALWAYS capture the trailing timezone (`Z` or offset) into `<_tz:gPatTimeZone>` and call the 5-argument `toDateTime($_mon, $_day, $_year, $_time, $_tz)`**. **NEVER** drop `Z` and call 4-argument `toDateTime($_mon, $_day, $_year, $_time)` on UTC logs — without `$_tz`, FortiSIEM treats the timestamp as the collector/system local timezone (e.g., UTC+8), shifting `deviceTime` by the timezone offset.
  - Always include `(?:\.\d+)?` before `<_tz:gPatTimeZone>` because fractional seconds/nanoseconds may be omitted on whole seconds:
    ```xml
    <when test="exist _eventTime">
        <switch>
            <case>
                <collectFieldsByRegex src="$_eventTime">
                    <regex><![CDATA[<_year:gPatYear>-<_mon:gPatMonNum>-<_day:gPatDay>[ T]<_time:gPatTime>(?:\.\d+)?<_tz:gPatTimeZone>]]></regex>
                </collectFieldsByRegex>
                <setEventAttribute attr="eventTime">toDateTime($_mon, $_day, $_year, $_time, $_tz)</setEventAttribute>
                <setEventAttribute attr="deviceTime">$eventTime</setEventAttribute>
            </case>
            <default/>
        </switch>
    </when>
    ```

### 5. Temporary Variables (`_`), Safe Conditionals (`exist` / `<otherwise/>`), & Standard Attributes (Critical)

- **Always Include `<otherwise/>` in Every `<choose>`**: Every `<choose>` block MUST end with `<otherwise/>` so that if no `<when>` branch matches, FortiSIEM exits cleanly instead of throwing `Failed to execute node: choose`.
- **Guard `$var` Comparisons with `exist` (ZERO TOLERANCE)**: **NEVER** evaluate `<when test="$var = '...'">` or `<when test="$var IN '...'">` (inside `<choose>` or standalone) without first guarding with `exist var` (or `not_exist var` earlier in the same `<choose>`). When an optional attribute like `_dryRun`, `type`, or `resourceType` is absent from a log, evaluating `$var = '...'` without `exist` throws `Failed to execute node: choose. Please check the usage of API and attribute name.` at runtime.
- **Underscore Prefix for Temporary Variables (`_var`)**: FortiSIEM silently drops any unprefixed attribute name not registered in its built-in Event Attribute dictionary, causing `exist` checks to always evaluate to `false`. **ALWAYS** store intermediate or non-standard fields used in `<when>`, `<choose>`, or `combineMsgId()` into underscore-prefixed temporary variables (`_rcode`, `_action`, `_srcIpAddr`, `_destIpAddr`, `_dryRun`).
- **String Concatenation**: Always use `combineMsgId("Prefix-", $_var)`. Never use `combine()`.
- **Case Conversion**: Use `toUpper($_var)` or `toLower($_var)`.
- **Single-Line Function Calls**: Keep function calls (`toDateTime(...)`, `divide(...)`, `combineMsgId(...)`) on a single line inside `<setEventAttribute>` without line breaks inside parentheses.
- **Standard Attributes**: Map fields to standard FortiSIEM attributes verified in official cloud parsers:
  - **Common**: `accountId`, `policyName`, `serviceName`, `resourceId`, `resourceName`, `resourceType`, `fwRule`, `fwAction`, `action`, `actionName`, `sessionId`, `srcIpAddr`, `srcIpPort`, `srcName`, `destIpAddr`, `destIpPort`, `destName`, `ipProto`, `appName`, `uriStem`, `uriQuery`, `httpMethod`, `httpStatusCode`, `httpVersion`, `httpUserAgent`, `status`, `details`, `errReason`, `eventAction`, `eventSeverity`, `attackName`, `cveId`, `emailId`, `user`, `targetUser`, `command`, `count`, `incidentId`.
  - **AWS**: `awsRegion`, `vpcId`, `ec2InstanceId`, `tlsVersion`, `tlsCipher`, `correlationId`.
  - **GCP**: `projectId`, `projectName`, `vpcName`, `subnetName`, `resourceZone`, `vmId`, `vmName`, `compRuleName`, `ruleIdStr`.
- **IP Validation**: Store raw JSON IP strings into temporary variables (`_srcIpAddr`, `_destIpAddr`) first, then validate with `gPatIpAddr` before assigning to `srcIpAddr` / `destIpAddr` (fallback to `srcName` / `destName` for values like `"private"` or hostnames).
- **Protocol Normalization**: Convert protocol strings (`TCP`, `UDP`, `ICMP`) to IANA numbers (`6`, `17`, `1`) via `convertStrToIntIpProto($_ipProto)`.

### 6. Fallback `eventType` & Enumeration

- Always initialize a fallback `eventType` (e.g., `AWS-WAF-Generic`, `GCP_Security_Generic`, `Azure_Activity_Generic`) right after header extraction so malformed or truncated JSON logs remain trackable.
- For multi-source cloud pipelines (such as a shared GCP Pub/Sub topic), use a tiered fallback: only classify unknown `logName` entries as `GCP_Audit_<name>` when `protoPayload.@type` is `AuditLog` or `logName` contains `cloudaudit.googleapis.com`; route other unknown cloud services to `GCP_Generic_<name>`.
- Whenever generating a parser, explicitly list all possible `eventType` patterns/values it can produce so the user knows which Event Types to pre-register in FortiSIEM.

### 7. Success & Failure Normalization

- Normalize execution outcomes to `status=success` or `status=failed` when applicable, based on the cloud provider's log format and documented outcome semantics. Absence of error fields may indicate success when supported by the source format (e.g., normal AWS CloudTrail API calls), unless explicit outcome evidence indicates otherwise.
- Preserve meaningful vendor-specific status values, such as service or lifecycle states and response codes. Do not force unrelated states into `success` or `failed`.
- For GCP Audit logs, successful calls often omit `protoPayload.status.code`; when `errorNoInt` is absent, retain the existing fallback to `protoPayload.authorizationInfo[0].granted` as outcome evidence.
- Keep `eventType` independent of execution outcome. NEVER append `_Success`, `_Failure`, `_Failed`, `_DryRun`, or any other outcome-specific suffix to `eventType`. Use `status` alone to represent execution outcome; preserve event-specific parsing against the base `eventType`.
- Guard optional fields with `exist` and follow the existing safe conditional rules. If outcome evidence is insufficient, do not invent a success or failure status.

### 8. Dry-Run Normalization Standard (Critical)

- Whenever the log explicitly indicates a dry-run or simulation, set `<setEventAttribute attr="status">dry-run</setEventAttribute>`.
- NEVER append `_DryRun` or any other dry-run-specific suffix to `eventType`. Dry-run detection must not modify the eventType established by normal classification.
- Dry-run status has highest precedence over generic `success` or `failed` assignments. Apply the override after normal status determination; do not overwrite it later.
- AWS: Detect `DryRunOperation` in `errorCode` / `errorString`, or an explicit true `requestParameters.dryRun` flag. Do not treat `DryRunOperation` alone as an ordinary failure; the final `status` must be `dry-run`.
- GCP: Detect explicit true `protoPayload.metadata.dryRun`, or `protoPayload.metadata.iamEnforcementMode` / `protoPayload.metadata.sgpEnforcementMode` equal to `DRY_RUN`.
- Azure / other clouds: Detect equivalent explicit simulation indicators (e.g., `dryRun`, `whatIf`, `validateOnly`) only when their meaning is established by the source log.
- Use temporary variables and guard optional-field comparisons with `exist`, following Section 5.

## Workflow Steps

1. **Inspect Sample Log**: Identify the cloud provider, log header prefix, timestamp precision/format, resource/ARN fields, nested JSON paths, and array structures (e.g., HTTP `headers` arrays where keys must be matched by regex rather than fixed array index `[0]`).
2. **Draft XML Parser**: Build `<eventFormatRecognizer>`, `<patternDefinitions>`, and `<parsingInstructions>` following the rules above.
3. **Self-Verify Before Output**:
   - Confirm zero occurrences of `</setAttribute>` — every `<setEventAttribute>` must close with `</setEventAttribute>`.
   - Confirm no `<when>` is nested inside any `<case>`; use flat `<choose>...<otherwise/></choose>` conditionals outside `<case>` blocks.
   - Confirm double-quoted XML attribute values contain no unescaped literal double quotes; use `\x22` for literal double quotes in regex patterns.
   - Confirm every `<collectFieldsByRegex>` is wrapped in `<switch><case>...</case><default/></switch>`.
   - Confirm every `<choose>` ends with `<otherwise/>` and every `$var = '...'` or `$var IN '...'` comparison is guarded by `exist var`.
   - Confirm every intermediate or non-standard variable used in `exist`, `test`, or `combineMsgId` starts with `_`.
   - Confirm `deviceTime` is explicitly populated, zero single-argument `toDateTime()` calls exist, and ISO 8601 timestamps capture `<_tz:gPatTimeZone>` with `(?:\.\d+)?` and 5-argument `toDateTime(..., $_tz)`.
   - Confirm zero inline regexes exist inside `<attr:pattern>` tags, and every pattern in `<patternDefinitions>` is used.
   - Confirm successful and failed non-dry-run events output `status=success` and `status=failed` respectively, explicit dry-run events always output `status=dry-run`, no rule appends any outcome-specific suffix to `eventType`, and later status logic cannot overwrite `dry-run`.
4. **Deliver Output**: Provide the clean XML block, a field mapping summary based on the user's sample log, and the exact list of `eventType` values/prefixes generated.

## Gotchas

- **Array Index Traps**: In AWS WAF logs, `httpRequest.headers` and `ruleGroupList` have dynamic element ordering. Never hardcode `headers[0]` or `ruleGroupList[0]` for fields that can appear at any index; extract them via regex against `$_body`.
- **EventType and Status Separation**: Run any `Event Type Specific Parsing` (`<when test="$eventType IN '...'">`) against the base `eventType`. Never append execution-outcome suffixes to `eventType`; normalize outcomes exclusively in `status`.
- **GCP Success / Dry-Run Handling**: Successful GCP Audit calls often omit `protoPayload.status.code`; fall back to `protoPayload.authorizationInfo[0].granted` when `errorNoInt` is absent, and set `status=dry-run` (without modifying `eventType`) when `protoPayload.metadata.dryRun = 'true'` or `iamEnforcementMode` / `sgpEnforcementMode` is `DRY_RUN`.
- **No Unnecessary Diffs**: If reviewing an existing parser that already passes all syntax and logic rules, state clearly that no changes are required rather than re-outputting identical XML. If fixes are needed, specify exact line numbers and reasons.