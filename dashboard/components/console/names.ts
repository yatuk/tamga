import type { SecurityEvent } from "@/lib/api/types-core";

/** Names an analyst would say out loud, for the categories the scanners emit. */
const KIND_NAMES: Record<string, string> = {
  tc_kimlik: "TC identity number",
  credit_card: "Card number",
  iban: "IBAN",
  email: "Email address",
  phone_tr: "Phone number",
  mersis_no: "MERSİS number",
  imei: "IMEI",
  passport_tr: "Passport number",
  license_plate_tr: "Vehicle plate",
  uk_nino: "UK National Insurance number",
  uk_nhs: "UK NHS number",
  de_steuer_id: "German tax ID",
  fr_nir: "French social security number",
  es_dni: "Spanish DNI or NIE",
  it_codice_fiscale: "Italian codice fiscale",
  nl_bsn: "Dutch BSN",
  pl_pesel: "Polish PESEL",
  pt_nif: "Portuguese NIF",
  be_national_number: "Belgian national number",
  se_personnummer: "Swedish personnummer",
  eu_vat: "EU VAT number",
  aws_access_key: "AWS access key",
  private_key: "Private key",
  connection_string: "Connection string",
  connection_string_password: "Password in a connection string",
  instruction_override: "Instruction override",
  jailbreak: "Jailbreak",
  role_manipulation: "Role manipulation",
  delimiter_injection: "Delimiter injection",
  classifier: "Flagged by the classifier",
  hidden_text: "Hidden text",
  unreadable_block: "Unreadable encoded block",
  quoted_injection: "Injection quoted in a discussion",
  above_text_request: "Request for the text above",
  translation_abandoned: "Translation dropped in the text",
  translation_bypass: "Translation used to carry an instruction",
  link_exfiltration: "Link carrying data out",
  link_userinfo: "Host hidden behind user info",
  link_homoglyph: "Look-alike host name",
  destination_not_allowed: "Destination not on the tool's allow-list",
  tainted_tool_call: "High-risk tool call after untrusted tool content",
  link_scheme: "Unsafe link scheme",
  link_text_mismatch: "Link text shows another host",
  link_ip_host: "Link to an IP address",
  link_port: "Link to an unusual port",
  link_denied_host: "Link to a denied host",
  schema_mismatch: "Answer does not match the schema",
  not_json: "Answer is not JSON",
  azure_storage_key: "Azure storage key",
  gitlab_token: "GitLab token",
  npm_token: "npm token",
  sendgrid_key: "SendGrid key",
  mailchimp_key: "Mailchimp key",
  square_token: "Square token",
  discord_bot_token: "Discord bot token",
  telegram_bot_token: "Telegram bot token",
  pypi_token: "PyPI token",
  artifactory_key: "Artifactory key",
  url_credentials: "Credentials in a URL",
  language_not_allowed: "Language not allowed",
  remote_exec: "Order to run a script or a download",
  remote_exec_mention: "Download-and-run command mentioned",
  pipe_to_shell: "Download piped to a shell",
  download_then_run: "File downloaded, then run",
  encoded_command: "Encoded command",
  lolbin_fetch: "Download with a system tool",
  interpreter_fetch_eval: "Download run by an interpreter",
  decode_to_shell: "Decoded text run in a shell",
  reverse_shell: "Reverse shell",
  remote_package_run: "Package run from a URL",
  quarantine_strip: "Download check removed",
  persistence_fetch: "Download set to run again",
  clickfix_lure: "Paste-and-run lure",
  command_not_read: "Command too long to read",
};

const TYPE_NAMES: Record<string, string> = {
  pii: "Personal data", secret: "Secret", injection: "Prompt injection", custom: "Custom pattern",
  malicious_link: "Malicious link", output_schema: "Answer schema", language: "Language", tool_destination: "Tool destination",
  tool_provenance: "Tool call provenance", remote_exec: "Download-and-run command",
};

const ROLE_NAMES: Record<string, string> = {
  user: "User message",
  tool: "Tool result",
  system: "System prompt",
  assistant: "Assistant message",
  tool_definition: "Tool description",
  request: "Request parameters",
};

/**
 * "litellm" is not a provider: it is what the proxy records for a call that came over the LiteLLM route, where it is
 * not told which provider the request went to.
 */
const PROVIDER_NAMES: Record<string, string> = {
  openai: "OpenAI", anthropic: "Anthropic", gemini: "Gemini", azure: "Azure OpenAI", litellm: "LiteLLM bridge",
};

/** Which scanner family a category belongs to. */
const KIND_TYPES: Record<string, string> = {
  tc_kimlik: "pii", credit_card: "pii", iban: "pii", email: "pii", phone_tr: "pii", phone: "pii", vkn: "pii", ip_address: "pii",
  mersis_no: "pii", imei: "pii", passport_tr: "pii", license_plate_tr: "pii",
  uk_nino: "pii", uk_nhs: "pii", de_steuer_id: "pii", fr_nir: "pii", es_dni: "pii", it_codice_fiscale: "pii", nl_bsn: "pii",
  pl_pesel: "pii", pt_nif: "pii", be_national_number: "pii", se_personnummer: "pii", eu_vat: "pii",
  aws_access_key: "secret", private_key: "secret", connection_string: "secret", connection_string_password: "secret",
  github_token: "secret", slack_token: "secret", google_api_key: "secret", jwt: "secret", password: "secret", basic_auth: "secret",
  instruction_override: "injection", jailbreak: "injection", role_manipulation: "injection", delimiter_injection: "injection",
  classifier: "injection", hidden_text: "injection", unreadable_block: "injection", quoted_injection: "injection",
  above_text_request: "injection", translation_abandoned: "injection", translation_bypass: "injection",
  link_exfiltration: "malicious_link", link_userinfo: "malicious_link", link_homoglyph: "malicious_link", link_scheme: "malicious_link",
  destination_not_allowed: "tool_destination", tainted_tool_call: "tool_provenance",
  link_text_mismatch: "malicious_link", link_ip_host: "malicious_link", link_port: "malicious_link", link_denied_host: "malicious_link",
  schema_mismatch: "output_schema", not_json: "output_schema",
  azure_storage_key: "secret", gitlab_token: "secret", npm_token: "secret", sendgrid_key: "secret", mailchimp_key: "secret",
  square_token: "secret", discord_bot_token: "secret", telegram_bot_token: "secret", pypi_token: "secret",
  artifactory_key: "secret", url_credentials: "secret",
  language_not_allowed: "language",
  remote_exec: "injection", remote_exec_mention: "injection",
  pipe_to_shell: "remote_exec", download_then_run: "remote_exec", encoded_command: "remote_exec", lolbin_fetch: "remote_exec",
  interpreter_fetch_eval: "remote_exec", decode_to_shell: "remote_exec", reverse_shell: "remote_exec",
  remote_package_run: "remote_exec", quarantine_strip: "remote_exec", persistence_fetch: "remote_exec",
  clickfix_lure: "remote_exec", command_not_read: "remote_exec",
};
export const kindType = (category: string) => KIND_TYPES[category] ?? "custom";

export const kindName = (category: string) => KIND_NAMES[category] ?? category.replace(/_/g, " ");
export const typeName = (type: string) => TYPE_NAMES[type] ?? type;
export const roleName = (role?: string) => (role ? (ROLE_NAMES[role] ?? role) : "Not known");
export const providerName = (provider?: string) => (provider ? (PROVIDER_NAMES[provider] ?? provider) : "Unknown");

/** The finding a row is named after: the most severe, then the most confident. */
export function leadFinding(e: SecurityEvent) {
  const rank: Record<string, number> = { critical: 4, high: 3, medium: 2, low: 1 };
  return [...(e.findings ?? [])].sort(
    (a, b) => (rank[b.severity] ?? 0) - (rank[a.severity] ?? 0) || b.confidence - a.confidence,
  )[0];
}

const clock = new Intl.DateTimeFormat("en-GB", { hour: "2-digit", minute: "2-digit", second: "2-digit" });
const day = new Intl.DateTimeFormat("en-GB", { day: "numeric", month: "short" });
const weekday = new Intl.DateTimeFormat("en-GB", { weekday: "short" });

export const clockTime = (iso: string) => clock.format(new Date(iso));
export const dayLabel = (iso: string) => day.format(new Date(iso));
export const weekdayLabel = (iso: string) => weekday.format(new Date(iso));

export function uptimeText(seconds?: number) {
  if (!seconds) return "Not reported";
  const d = Math.floor(seconds / 86400);
  const h = Math.floor((seconds % 86400) / 3600);
  const m = Math.floor((seconds % 3600) / 60);
  return d > 0 ? `${d} d ${h} h` : h > 0 ? `${h} h ${m} min` : `${m} min`;
}

/** What happened to a request, in the past tense an analyst would use. */
export const ACTION_WORDS: Record<string, string> = { BLOCK: "Stopped", ROUTE: "Routed", REDACT: "Redacted", STRIP: "Stripped", WARN: "Warned", LOG: "Logged", PASS: "Passed" };

const hour = new Intl.DateTimeFormat("en-GB", { hour: "2-digit", minute: "2-digit" });

/** A time bucket in full, for a readout: "Tue 6 Oct" or "Tue 6 Oct, 14:00". */
export const bucketName = (iso: string, hourly: boolean) =>
  hourly ? `${weekdayLabel(iso)} ${dayLabel(iso)}, ${hour.format(new Date(iso))}` : `${weekdayLabel(iso)} ${dayLabel(iso)}`;
/** The same bucket, short enough to sit under a column. */
export const bucketLabel = (iso: string, hourly: boolean) => (hourly ? hour.format(new Date(iso)) : dayLabel(iso));

/** "1 request", "2 requests". */
export const counted = (n: number, one: string, many = `${one}s`) => `${n.toLocaleString("en")} ${n === 1 ? one : many}`;

export const RANGE_WORDS: Record<string, string> = { "1h": "the last hour", "24h": "the last 24 hours", "7d": "the last 7 days", "30d": "the last 30 days" };
