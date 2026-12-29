use std::cmp::Reverse;
use std::sync::OnceLock;

use regex::{Regex, RegexSet, RegexSetBuilder};

use crate::bip39::scan_bip39_phrases;
use crate::{DetectorInfo, SecretMatch};

pub(crate) static DETECTOR_CATALOG: &[DetectorInfo] = &[
    // --- 1. AI & LLM Keys (12 rules) ---
    DetectorInfo {
        id: "OPENAI_PROJECT_KEY",
        category: "ai_llm",
        description: "OpenAI project, service-account, or admin API key (sk-proj-)",
    },
    DetectorInfo {
        id: "OPENAI_API_KEY",
        category: "ai_llm",
        description: "OpenAI legacy or user API key (sk-)",
    },
    DetectorInfo {
        id: "ANTHROPIC_API_KEY",
        category: "ai_llm",
        description: "Anthropic Claude API key (sk-ant-)",
    },
    DetectorInfo {
        id: "GOOGLE_GEMINI_API_KEY",
        category: "ai_llm",
        description: "Google Cloud / Gemini API key (AIza)",
    },
    DetectorInfo {
        id: "HUGGINGFACE_TOKEN",
        category: "ai_llm",
        description: "HuggingFace user or fine-grained access token (hf_)",
    },
    DetectorInfo {
        id: "OPENROUTER_API_KEY",
        category: "ai_llm",
        description: "OpenRouter unified LLM API key (sk-or-v1-)",
    },
    DetectorInfo {
        id: "GROQ_API_KEY",
        category: "ai_llm",
        description: "Groq Cloud inference API key (gsk_)",
    },
    DetectorInfo {
        id: "PERPLEXITY_API_KEY",
        category: "ai_llm",
        description: "Perplexity AI API key (pplx-)",
    },
    DetectorInfo {
        id: "REPLICATE_API_TOKEN",
        category: "ai_llm",
        description: "Replicate model inference API token (r8_)",
    },
    DetectorInfo {
        id: "FIREWORKS_API_KEY",
        category: "ai_llm",
        description: "Fireworks AI API key (fw_ or contextual assignment)",
    },
    DetectorInfo {
        id: "TOGETHER_API_KEY",
        category: "ai_llm",
        description: "Together AI API key (tgp_v1_ or contextual assignment)",
    },
    DetectorInfo {
        id: "MISTRAL_API_KEY",
        category: "ai_llm",
        description: "Mistral AI contextual API key assignment",
    },
    // --- 2. Git & Package Registries (12 rules) ---
    DetectorInfo {
        id: "GITHUB_PAT_CLASSIC",
        category: "git_registry",
        description: "GitHub classic personal access token (ghp_)",
    },
    DetectorInfo {
        id: "GITHUB_PAT_FINE_GRAINED",
        category: "git_registry",
        description: "GitHub fine-grained personal access token (github_pat_)",
    },
    DetectorInfo {
        id: "GITHUB_OAUTH_TOKEN",
        category: "git_registry",
        description: "GitHub OAuth access token (gho_)",
    },
    DetectorInfo {
        id: "GITHUB_USER_TO_SERVER_TOKEN",
        category: "git_registry",
        description: "GitHub App user-to-server token (ghu_)",
    },
    DetectorInfo {
        id: "GITHUB_APP_INSTALLATION_TOKEN",
        category: "git_registry",
        description: "GitHub App server-to-server installation token (ghs_)",
    },
    DetectorInfo {
        id: "GITHUB_REFRESH_TOKEN",
        category: "git_registry",
        description: "GitHub App refresh token (ghr_)",
    },
    DetectorInfo {
        id: "GITLAB_PAT",
        category: "git_registry",
        description: "GitLab personal, project, or deploy access token (glpat-)",
    },
    DetectorInfo {
        id: "NPM_ACCESS_TOKEN",
        category: "git_registry",
        description: "npm registry automation or publish token (npm_)",
    },
    DetectorInfo {
        id: "PYPI_API_TOKEN",
        category: "git_registry",
        description: "PyPI package upload macaroon token (pypi-)",
    },
    DetectorInfo {
        id: "CRATES_IO_TOKEN",
        category: "git_registry",
        description: "Rust crates.io registry API token (cio)",
    },
    DetectorInfo {
        id: "DOCKER_HUB_PAT",
        category: "git_registry",
        description: "Docker Hub personal access token (dckr_pat_)",
    },
    DetectorInfo {
        id: "NUGET_API_KEY",
        category: "git_registry",
        description: "NuGet gallery publish API key (oy2 or contextual)",
    },
    // --- 3. Cloud & Infrastructure (15 rules) ---
    DetectorInfo {
        id: "AWS_ACCESS_KEY_ID",
        category: "cloud_infra",
        description: "AWS permanent IAM access key ID (AKIA)",
    },
    DetectorInfo {
        id: "AWS_TEMP_SESSION_KEY",
        category: "cloud_infra",
        description: "AWS STS temporary session access key ID (ASIA)",
    },
    DetectorInfo {
        id: "AWS_SECRET_ACCESS_KEY",
        category: "cloud_infra",
        description: "AWS secret access key contextual assignment",
    },
    DetectorInfo {
        id: "GCP_OAUTH_TOKEN",
        category: "cloud_infra",
        description: "Google Cloud OAuth 2.0 bearer access token (ya29.)",
    },
    DetectorInfo {
        id: "GCP_SERVICE_ACCOUNT_KEY",
        category: "cloud_infra",
        description: "Google Cloud service account private_key JSON field",
    },
    DetectorInfo {
        id: "AZURE_SAS_TOKEN",
        category: "cloud_infra",
        description: "Azure Shared Access Signature query token (sv=...&sig=...)",
    },
    DetectorInfo {
        id: "AZURE_CONNECTION_STRING",
        category: "cloud_infra",
        description: "Azure Storage / ServiceBus connection string AccountKey",
    },
    DetectorInfo {
        id: "CLOUDFLARE_API_TOKEN",
        category: "cloud_infra",
        description: "Cloudflare API token or global key assignment",
    },
    DetectorInfo {
        id: "DIGITALOCEAN_PAT",
        category: "cloud_infra",
        description: "DigitalOcean personal access token (dop_v1_)",
    },
    DetectorInfo {
        id: "DIGITALOCEAN_OAUTH_TOKEN",
        category: "cloud_infra",
        description: "DigitalOcean OAuth or refresh token (doo_v1_ / dor_v1_)",
    },
    DetectorInfo {
        id: "SUPABASE_ACCESS_TOKEN",
        category: "cloud_infra",
        description: "Supabase personal or management access token (sbp_)",
    },
    DetectorInfo {
        id: "HASHICORP_VAULT_TOKEN",
        category: "cloud_infra",
        description: "HashiCorp Vault service or batch token (hvs. / hvb.)",
    },
    DetectorInfo {
        id: "DATABRICKS_PAT",
        category: "cloud_infra",
        description: "Databricks workspace personal access token (dapi)",
    },
    DetectorInfo {
        id: "GRAFANA_SERVICE_ACCOUNT_TOKEN",
        category: "cloud_infra",
        description: "Grafana service account or cloud API token (glsa_ / glc_)",
    },
    DetectorInfo {
        id: "VERCEL_NETLIFY_TOKEN",
        category: "cloud_infra",
        description: "Vercel or Netlify personal/deploy access token",
    },
    // --- 4. Payments & SaaS (17 rules) ---
    DetectorInfo {
        id: "STRIPE_LIVE_SECRET_KEY",
        category: "payments_saas",
        description: "Stripe live secret API key (sk_live_)",
    },
    DetectorInfo {
        id: "STRIPE_RESTRICTED_KEY",
        category: "payments_saas",
        description: "Stripe live restricted API key (rk_live_)",
    },
    DetectorInfo {
        id: "STRIPE_WEBHOOK_SECRET",
        category: "payments_saas",
        description: "Stripe webhook endpoint signing secret (whsec_)",
    },
    DetectorInfo {
        id: "SHOPIFY_ACCESS_TOKEN",
        category: "payments_saas",
        description: "Shopify admin, shared, or custom app access token (shpat_ / shpss_)",
    },
    DetectorInfo {
        id: "SLACK_BOT_TOKEN",
        category: "payments_saas",
        description: "Slack bot user OAuth token (xoxb-)",
    },
    DetectorInfo {
        id: "SLACK_USER_TOKEN",
        category: "payments_saas",
        description: "Slack user OAuth token (xoxp-)",
    },
    DetectorInfo {
        id: "SLACK_APP_TOKEN",
        category: "payments_saas",
        description: "Slack app-level socket token (xapp-)",
    },
    DetectorInfo {
        id: "SLACK_WEBHOOK_URL",
        category: "payments_saas",
        description: "Slack incoming webhook service URL",
    },
    DetectorInfo {
        id: "DISCORD_BOT_TOKEN",
        category: "payments_saas",
        description: "Discord bot authentication token",
    },
    DetectorInfo {
        id: "DISCORD_WEBHOOK_URL",
        category: "payments_saas",
        description: "Discord incoming channel webhook URL",
    },
    DetectorInfo {
        id: "TELEGRAM_BOT_TOKEN",
        category: "payments_saas",
        description: "Telegram BotFather HTTP API token",
    },
    DetectorInfo {
        id: "SENDGRID_API_KEY",
        category: "payments_saas",
        description: "Twilio SendGrid mail API key (SG.)",
    },
    DetectorInfo {
        id: "TWILIO_API_KEY",
        category: "payments_saas",
        description: "Twilio API key SID (SK + 32 hex)",
    },
    DetectorInfo {
        id: "MAILGUN_API_KEY",
        category: "payments_saas",
        description: "Mailgun private API key (key-)",
    },
    DetectorInfo {
        id: "POSTMAN_API_KEY",
        category: "payments_saas",
        description: "Postman workspace API key (PMAK-)",
    },
    DetectorInfo {
        id: "LINEAR_API_KEY",
        category: "payments_saas",
        description: "Linear personal API key (lin_api_)",
    },
    DetectorInfo {
        id: "NOTION_API_TOKEN",
        category: "payments_saas",
        description: "Notion internal integration secret (ntn_ / secret_)",
    },
    // --- 5. Crypto, Auth & PII Secrets (9 rules) ---
    DetectorInfo {
        id: "JWT_TOKEN",
        category: "crypto_auth_pii",
        description: "JSON Web Token (3-segment base64url with validated JSON header)",
    },
    DetectorInfo {
        id: "PEM_PRIVATE_KEY",
        category: "crypto_auth_pii",
        description: "PEM-encoded RSA, EC, DSA, PGP, or PKCS#8 private key",
    },
    DetectorInfo {
        id: "SSH_PUTTY_PRIVATE_KEY",
        category: "crypto_auth_pii",
        description: "OpenSSH or PuTTY private key block",
    },
    DetectorInfo {
        id: "DB_URI_CREDENTIALS",
        category: "crypto_auth_pii",
        description: "Database connection URI with embedded non-placeholder password",
    },
    DetectorInfo {
        id: "URL_BASIC_AUTH_CREDENTIALS",
        category: "crypto_auth_pii",
        description: "URL with embedded user:password basic-auth credentials",
    },
    DetectorInfo {
        id: "AUTH_BEARER_BASIC_HEADER",
        category: "crypto_auth_pii",
        description: "HTTP Authorization Bearer or Basic credential header",
    },
    DetectorInfo {
        id: "BIP39_SEED_PHRASE",
        category: "crypto_auth_pii",
        description: "BIP-39 12/15/18/21/24-word mnemonic recovery seed phrase",
    },
    DetectorInfo {
        id: "CREDIT_CARD_LUHN",
        category: "crypto_auth_pii",
        description: "Payment card number (13-19 digits with valid IIN prefix and Luhn check)",
    },
    DetectorInfo {
        id: "OTP_6DIGIT",
        category: "crypto_auth_pii",
        description: "6-digit one-time verification passcode (standalone or contextual EN/AR)",
    },
];

#[derive(Clone, Copy, PartialEq, Eq)]
enum RuleValidator {
    Standard,
    NonAlnumLeft,
    NonAlnumBoth,
    AwsKeyBoundary,
    JwtHeader,
    DbUriPassword,
    PrivateKeyBlock,
    AzureSasSig,
}

struct CompiledRegexRule {
    id: &'static str,
    category: &'static str,
    priority: usize,
    regex: Regex,
    prefer_group_1: bool,
    validator: RuleValidator,
}

struct CompiledRuleSet {
    /// Pure-literal SIMD/Aho-Corasick prefilter matching guaranteed substrings for
    /// 61 of the 62 regex rules in a single linear pass (no NFA/PikeVM overhead).
    prefilter: RegexSet,
    /// Maps each prefilter pattern index -> index into `rules`.
    prefilter_to_rule: Vec<usize>,
    /// Index of `DISCORD_BOT_TOKEN` (no multi-char fixed literal; uses cheap byte guard).
    discord_bot_rule_idx: Option<usize>,
    rules: Vec<CompiledRegexRule>,
}

struct RegexRuleSpec {
    id: &'static str,
    category: &'static str,
    pattern: &'static str,
    /// Sound necessary-condition literal regexes (ASCII-only, no complex NFA constructs)
    /// for the single-pass prefilter. Empty means checked via dedicated fast byte guard.
    prefilter_literals: &'static [&'static str],
    prefer_group_1: bool,
    validator: RuleValidator,
}

const REGEX_SPECS: &[RegexRuleSpec] = &[
    // AI & LLM
    RegexRuleSpec {
        id: "OPENAI_PROJECT_KEY",
        category: "ai_llm",
        pattern: r"sk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{20,}",
        prefilter_literals: &["sk-proj-", "sk-svcacct-", "sk-admin-"],
        prefer_group_1: false,
        validator: RuleValidator::NonAlnumLeft,
    },
    RegexRuleSpec {
        id: "OPENAI_API_KEY",
        category: "ai_llm",
        pattern: r"sk-[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20}|sk-[A-Za-z0-9]{32,}",
        prefilter_literals: &["sk-"],
        prefer_group_1: false,
        validator: RuleValidator::NonAlnumBoth,
    },
    RegexRuleSpec {
        id: "ANTHROPIC_API_KEY",
        category: "ai_llm",
        pattern: r"sk-ant-(?:api\d{2}-|admin\d{2}-)?[A-Za-z0-9_-]{20,}",
        prefilter_literals: &["sk-ant-"],
        prefer_group_1: false,
        validator: RuleValidator::NonAlnumLeft,
    },
    RegexRuleSpec {
        id: "GOOGLE_GEMINI_API_KEY",
        category: "ai_llm",
        pattern: r"AIza[0-9A-Za-z_-]{30,}",
        prefilter_literals: &["AIza"],
        prefer_group_1: false,
        validator: RuleValidator::NonAlnumLeft,
    },
    RegexRuleSpec {
        id: "HUGGINGFACE_TOKEN",
        category: "ai_llm",
        pattern: r"hf_[A-Za-z0-9]{28,}",
        prefilter_literals: &["hf_"],
        prefer_group_1: false,
        validator: RuleValidator::NonAlnumBoth,
    },
    RegexRuleSpec {
        id: "OPENROUTER_API_KEY",
        category: "ai_llm",
        pattern: r"sk-or-v1-[A-Za-z0-9]{32,}",
        prefilter_literals: &["sk-or-v1-"],
        prefer_group_1: false,
        validator: RuleValidator::NonAlnumBoth,
    },
    RegexRuleSpec {
        id: "GROQ_API_KEY",
        category: "ai_llm",
        pattern: r"gsk_[A-Za-z0-9]{28,}",
        prefilter_literals: &["gsk_"],
        prefer_group_1: false,
        validator: RuleValidator::NonAlnumBoth,
    },
    RegexRuleSpec {
        id: "PERPLEXITY_API_KEY",
        category: "ai_llm",
        pattern: r"pplx-[A-Za-z0-9]{28,}",
        prefilter_literals: &["pplx-"],
        prefer_group_1: false,
        validator: RuleValidator::NonAlnumBoth,
    },
    RegexRuleSpec {
        id: "REPLICATE_API_TOKEN",
        category: "ai_llm",
        pattern: r"r8_[A-Za-z0-9]{28,}",
        prefilter_literals: &["r8_"],
        prefer_group_1: false,
        validator: RuleValidator::NonAlnumBoth,
    },
    RegexRuleSpec {
        id: "FIREWORKS_API_KEY",
        category: "ai_llm",
        pattern: r#"\bfw_[A-Za-z0-9]{24,}\b|(?i)\bfireworks[_a-z0-9]*(?:api[_-]?)?(?:key|token)\b(?:\\*["'])?\s*[:=]\s*(?:\\*["'])?([A-Za-z0-9_-]{24,})(?:\\*["'])?"#,
        prefilter_literals: &["fw_", "(?i-u)fireworks"],
        prefer_group_1: true,
        validator: RuleValidator::Standard,
    },
    RegexRuleSpec {
        id: "TOGETHER_API_KEY",
        category: "ai_llm",
        pattern: r#"\btgp_v1_[A-Za-z0-9_-]{24,}|(?i)\btogether[_a-z0-9]*(?:api[_-]?)?(?:key|token)\b(?:\\*["'])?\s*[:=]\s*(?:\\*["'])?([A-Za-z0-9_-]{24,})(?:\\*["'])?"#,
        prefilter_literals: &["tgp_v1_", "(?i-u)together"],
        prefer_group_1: true,
        validator: RuleValidator::Standard,
    },
    RegexRuleSpec {
        id: "MISTRAL_API_KEY",
        category: "ai_llm",
        pattern: r#"(?i)\bmistral[_a-z0-9]*(?:api[_-]?)?(?:key|token)\b(?:\\*["'])?\s*[:=]\s*(?:\\*["'])?([A-Za-z0-9_-]{24,})(?:\\*["'])?"#,
        prefilter_literals: &["(?i-u)mistral"],
        prefer_group_1: true,
        validator: RuleValidator::Standard,
    },
    // Git & Package Registries
    RegexRuleSpec {
        id: "GITHUB_PAT_CLASSIC",
        category: "git_registry",
        pattern: r"ghp_[A-Za-z0-9]{30,}",
        prefilter_literals: &["ghp_"],
        prefer_group_1: false,
        validator: RuleValidator::NonAlnumBoth,
    },
    RegexRuleSpec {
        id: "GITHUB_PAT_FINE_GRAINED",
        category: "git_registry",
        pattern: r"github_pat_[A-Za-z0-9_]{30,}",
        prefilter_literals: &["github_pat_"],
        prefer_group_1: false,
        validator: RuleValidator::NonAlnumLeft,
    },
    RegexRuleSpec {
        id: "GITHUB_OAUTH_TOKEN",
        category: "git_registry",
        pattern: r"gho_[A-Za-z0-9]{30,}",
        prefilter_literals: &["gho_"],
        prefer_group_1: false,
        validator: RuleValidator::NonAlnumBoth,
    },
    RegexRuleSpec {
        id: "GITHUB_USER_TO_SERVER_TOKEN",
        category: "git_registry",
        pattern: r"ghu_[A-Za-z0-9]{30,}",
        prefilter_literals: &["ghu_"],
        prefer_group_1: false,
        validator: RuleValidator::NonAlnumBoth,
    },
    RegexRuleSpec {
        id: "GITHUB_APP_INSTALLATION_TOKEN",
        category: "git_registry",
        pattern: r"ghs_[A-Za-z0-9]{30,}",
        prefilter_literals: &["ghs_"],
        prefer_group_1: false,
        validator: RuleValidator::NonAlnumBoth,
    },
    RegexRuleSpec {
        id: "GITHUB_REFRESH_TOKEN",
        category: "git_registry",
        pattern: r"ghr_[A-Za-z0-9]{30,}",
        prefilter_literals: &["ghr_"],
        prefer_group_1: false,
        validator: RuleValidator::NonAlnumBoth,
    },
    RegexRuleSpec {
        id: "GITLAB_PAT",
        category: "git_registry",
        pattern: r"glpat-[A-Za-z0-9_.-]{19,}[A-Za-z0-9_-]",
        prefilter_literals: &["glpat-"],
        prefer_group_1: false,
        validator: RuleValidator::NonAlnumLeft,
    },
    RegexRuleSpec {
        id: "NPM_ACCESS_TOKEN",
        category: "git_registry",
        pattern: r"npm_[A-Za-z0-9]{30,}",
        prefilter_literals: &["npm_"],
        prefer_group_1: false,
        validator: RuleValidator::NonAlnumBoth,
    },
    RegexRuleSpec {
        id: "PYPI_API_TOKEN",
        category: "git_registry",
        pattern: r"pypi-[A-Za-z0-9_-]{32,}",
        prefilter_literals: &["pypi-"],
        prefer_group_1: false,
        validator: RuleValidator::NonAlnumLeft,
    },
    RegexRuleSpec {
        id: "CRATES_IO_TOKEN",
        category: "git_registry",
        pattern: r"\bcio[A-Za-z0-9]{30,48}\b",
        prefilter_literals: &["cio"],
        prefer_group_1: false,
        validator: RuleValidator::Standard,
    },
    RegexRuleSpec {
        id: "DOCKER_HUB_PAT",
        category: "git_registry",
        pattern: r"dckr_pat_[A-Za-z0-9_-]{24,}",
        prefilter_literals: &["dckr_pat_"],
        prefer_group_1: false,
        validator: RuleValidator::NonAlnumLeft,
    },
    RegexRuleSpec {
        id: "NUGET_API_KEY",
        category: "git_registry",
        pattern: r#"\boy2[a-z0-9]{43}\b|(?i)\bnuget[_a-z0-9]*(?:api[_-]?)?(?:key|token)\b(?:\\*["'])?\s*[:=]\s*(?:\\*["'])?([A-Za-z0-9_-]{24,})(?:\\*["'])?"#,
        prefilter_literals: &["oy2", "(?i-u)nuget"],
        prefer_group_1: true,
        validator: RuleValidator::Standard,
    },
    // Cloud & Infrastructure
    RegexRuleSpec {
        id: "AWS_ACCESS_KEY_ID",
        category: "cloud_infra",
        pattern: r"(?:AKIA|ABIA|ACCA|AGPA|AIDA|AIPA|ANPA|ANVA|APKA|AROA|ASCA|AZCA)[0-9A-Z]{16}",
        prefilter_literals: &[
            "AKIA", "ABIA", "ACCA", "AGPA", "AIDA", "AIPA", "ANPA", "ANVA", "APKA", "AROA", "ASCA",
            "AZCA",
        ],
        prefer_group_1: false,
        validator: RuleValidator::AwsKeyBoundary,
    },
    RegexRuleSpec {
        id: "AWS_TEMP_SESSION_KEY",
        category: "cloud_infra",
        pattern: r"ASIA[0-9A-Z]{16}",
        prefilter_literals: &["ASIA"],
        prefer_group_1: false,
        validator: RuleValidator::AwsKeyBoundary,
    },
    RegexRuleSpec {
        id: "AWS_SECRET_ACCESS_KEY",
        category: "cloud_infra",
        pattern: r#"(?i)\baws[_-]?(?:secret[_-]?(?:access[_-]?)?key|session[_-]?token)\b(?:\\*["'])?\s*[:=]\s*(?:\\*["'])?((?:[A-Za-z0-9/+=]|\\/){36,})(?:\\*["'])?"#,
        prefilter_literals: &["(?i-u)aws"],
        prefer_group_1: true,
        validator: RuleValidator::Standard,
    },
    RegexRuleSpec {
        id: "GCP_OAUTH_TOKEN",
        category: "cloud_infra",
        pattern: r"ya29\.[0-9A-Za-z_-]{24,}",
        prefilter_literals: &[r"ya29\."],
        prefer_group_1: false,
        validator: RuleValidator::NonAlnumLeft,
    },
    RegexRuleSpec {
        id: "GCP_SERVICE_ACCOUNT_KEY",
        category: "cloud_infra",
        pattern: r#""private_key"\s*:\s*"-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----[^"]+""#,
        prefilter_literals: &["PRIVATE KEY"],
        prefer_group_1: false,
        validator: RuleValidator::PrivateKeyBlock,
    },
    RegexRuleSpec {
        id: "AZURE_SAS_TOKEN",
        category: "cloud_infra",
        pattern: r#"(?i)sv=20\d{2}-\d{2}-\d{2}&[^\s"'<>\\]{3,1024}?sig=[A-Za-z0-9%+/=]{24,256}|(?i)sig=[A-Za-z0-9%+/=]{24,256}&[^\s"'<>\\]{3,1024}?sv=20\d{2}-\d{2}-\d{2}"#,
        prefilter_literals: &["(?i-u)sig="],
        prefer_group_1: false,
        validator: RuleValidator::AzureSasSig,
    },
    RegexRuleSpec {
        id: "AZURE_CONNECTION_STRING",
        category: "cloud_infra",
        pattern: r"(?i)\b(?:AccountKey|SharedAccessKey)=((?:[A-Za-z0-9+/]|\\/){32,}={0,2})",
        prefilter_literals: &["(?i-u)accountkey=", "(?i-u)sharedaccesskey="],
        prefer_group_1: true,
        validator: RuleValidator::Standard,
    },
    RegexRuleSpec {
        id: "CLOUDFLARE_API_TOKEN",
        category: "cloud_infra",
        pattern: r#"(?i)\b(?:cloudflare|cf)[_-]?(?:api[_-]?)?(?:token|key)\b(?:\\*["'])?\s*[:=]\s*(?:\\*["'])?([A-Za-z0-9_-]{32,})(?:\\*["'])?"#,
        prefilter_literals: &[
            "(?i-u)cloudflare",
            "(?i-u)cf_",
            "(?i-u)cf-",
            "(?i-u)cfapi",
            "(?i-u)cftoken",
            "(?i-u)cfkey",
        ],
        prefer_group_1: true,
        validator: RuleValidator::Standard,
    },
    RegexRuleSpec {
        id: "DIGITALOCEAN_PAT",
        category: "cloud_infra",
        pattern: r"dop_v1_[A-Za-z0-9]{32,72}",
        prefilter_literals: &["dop_v1_"],
        prefer_group_1: false,
        validator: RuleValidator::NonAlnumBoth,
    },
    RegexRuleSpec {
        id: "DIGITALOCEAN_OAUTH_TOKEN",
        category: "cloud_infra",
        pattern: r"do[or]_v1_[A-Za-z0-9]{32,72}",
        prefilter_literals: &["doo_v1_", "dor_v1_"],
        prefer_group_1: false,
        validator: RuleValidator::NonAlnumBoth,
    },
    RegexRuleSpec {
        id: "SUPABASE_ACCESS_TOKEN",
        category: "cloud_infra",
        pattern: r"sbp_(?:v\d+_)?[A-Za-z0-9]{28,72}",
        prefilter_literals: &["sbp_"],
        prefer_group_1: false,
        validator: RuleValidator::NonAlnumBoth,
    },
    RegexRuleSpec {
        id: "HASHICORP_VAULT_TOKEN",
        category: "cloud_infra",
        pattern: r"hv[sb]\.[A-Za-z0-9_-]{24,}",
        prefilter_literals: &[r"hvs\.", r"hvb\."],
        prefer_group_1: false,
        validator: RuleValidator::NonAlnumLeft,
    },
    RegexRuleSpec {
        id: "DATABRICKS_PAT",
        category: "cloud_infra",
        pattern: r"dapi[a-fA-F0-9]{28,40}(?:-\d)?",
        prefilter_literals: &["dapi"],
        prefer_group_1: false,
        validator: RuleValidator::NonAlnumBoth,
    },
    RegexRuleSpec {
        id: "GRAFANA_SERVICE_ACCOUNT_TOKEN",
        category: "cloud_infra",
        pattern: r"(?:glsa_[A-Za-z0-9_]{28,}|glc_[A-Za-z0-9+/=_-]{32,})",
        prefilter_literals: &["glsa_", "glc_"],
        prefer_group_1: false,
        validator: RuleValidator::NonAlnumLeft,
    },
    RegexRuleSpec {
        id: "VERCEL_NETLIFY_TOKEN",
        category: "cloud_infra",
        pattern: r#"\bnfp_[A-Za-z0-9]{28,}\b|(?i)\b(?:vercel|netlify)[_a-z0-9]*(?:auth[_-]?|api[_-]?)?(?:token|key)\b(?:\\*["'])?\s*[:=]\s*(?:\\*["'])?([A-Za-z0-9_-]{24,})(?:\\*["'])?"#,
        prefilter_literals: &["nfp_", "(?i-u)vercel", "(?i-u)netlify"],
        prefer_group_1: true,
        validator: RuleValidator::Standard,
    },
    // Payments & SaaS
    RegexRuleSpec {
        id: "STRIPE_LIVE_SECRET_KEY",
        category: "payments_saas",
        pattern: r"sk_live_[0-9a-zA-Z]{20,}",
        prefilter_literals: &["sk_live_"],
        prefer_group_1: false,
        validator: RuleValidator::NonAlnumBoth,
    },
    RegexRuleSpec {
        id: "STRIPE_RESTRICTED_KEY",
        category: "payments_saas",
        pattern: r"rk_live_[0-9a-zA-Z]{20,}",
        prefilter_literals: &["rk_live_"],
        prefer_group_1: false,
        validator: RuleValidator::NonAlnumBoth,
    },
    RegexRuleSpec {
        id: "STRIPE_WEBHOOK_SECRET",
        category: "payments_saas",
        pattern: r"whsec_[0-9a-zA-Z]{24,}",
        prefilter_literals: &["whsec_"],
        prefer_group_1: false,
        validator: RuleValidator::NonAlnumBoth,
    },
    RegexRuleSpec {
        id: "SHOPIFY_ACCESS_TOKEN",
        category: "payments_saas",
        pattern: r"shp(?:at|ss|ca|pa)_[A-Za-z0-9]{24,}",
        prefilter_literals: &["shpat_", "shpss_", "shpca_", "shppa_"],
        prefer_group_1: false,
        validator: RuleValidator::NonAlnumBoth,
    },
    RegexRuleSpec {
        id: "SLACK_BOT_TOKEN",
        category: "payments_saas",
        pattern: r"xoxb-[0-9A-Za-z-]{24,}",
        prefilter_literals: &["xoxb-"],
        prefer_group_1: false,
        validator: RuleValidator::NonAlnumBoth,
    },
    RegexRuleSpec {
        id: "SLACK_USER_TOKEN",
        category: "payments_saas",
        pattern: r"xoxp-[0-9A-Za-z-]{24,}",
        prefilter_literals: &["xoxp-"],
        prefer_group_1: false,
        validator: RuleValidator::NonAlnumBoth,
    },
    RegexRuleSpec {
        id: "SLACK_APP_TOKEN",
        category: "payments_saas",
        pattern: r"xapp-[0-9A-Za-z-]{24,}",
        prefilter_literals: &["xapp-"],
        prefer_group_1: false,
        validator: RuleValidator::NonAlnumBoth,
    },
    RegexRuleSpec {
        id: "SLACK_WEBHOOK_URL",
        category: "payments_saas",
        pattern: r"(?i)https://hooks\.slack\.com/services/T[A-Za-z0-9_]{6,16}/B[A-Za-z0-9_]{6,16}/[A-Za-z0-9_]{16,}",
        prefilter_literals: &[r"(?i-u)hooks\.slack\.com/services/"],
        prefer_group_1: false,
        validator: RuleValidator::Standard,
    },
    RegexRuleSpec {
        id: "DISCORD_BOT_TOKEN",
        category: "payments_saas",
        pattern: r"\b[MNO][A-Za-z0-9_-]{22,28}\.[A-Za-z0-9_-]{6}\.[A-Za-z0-9_-]{26,}",
        prefilter_literals: &[],
        prefer_group_1: false,
        validator: RuleValidator::Standard,
    },
    RegexRuleSpec {
        id: "DISCORD_WEBHOOK_URL",
        category: "payments_saas",
        pattern: r"(?i)https://(?:ptb\.|canary\.)?discord(?:app)?\.com/api(?:/v\d{1,2})?/webhooks/\d{14,22}/[A-Za-z0-9_-]{40,}",
        prefilter_literals: &["(?i-u)webhooks/"],
        prefer_group_1: false,
        validator: RuleValidator::Standard,
    },
    RegexRuleSpec {
        id: "TELEGRAM_BOT_TOKEN",
        category: "payments_saas",
        pattern: r"\b\d{8,12}:AA[A-Za-z0-9_-]{30,}",
        prefilter_literals: &[":AA"],
        prefer_group_1: false,
        validator: RuleValidator::Standard,
    },
    RegexRuleSpec {
        id: "SENDGRID_API_KEY",
        category: "payments_saas",
        pattern: r"SG\.[A-Za-z0-9_-]{16,36}\.[A-Za-z0-9_-]{28,}",
        prefilter_literals: &[r"SG\."],
        prefer_group_1: false,
        validator: RuleValidator::NonAlnumLeft,
    },
    RegexRuleSpec {
        id: "TWILIO_API_KEY",
        category: "payments_saas",
        pattern: r"\bSK[0-9a-fA-F]{32}\b",
        prefilter_literals: &["SK"],
        prefer_group_1: false,
        validator: RuleValidator::Standard,
    },
    RegexRuleSpec {
        id: "MAILGUN_API_KEY",
        category: "payments_saas",
        pattern: r"key-[0-9a-fA-F]{32}",
        prefilter_literals: &["key-"],
        prefer_group_1: false,
        validator: RuleValidator::NonAlnumBoth,
    },
    RegexRuleSpec {
        id: "POSTMAN_API_KEY",
        category: "payments_saas",
        pattern: r"PMAK-[a-fA-F0-9]{24}-[a-fA-F0-9]{34}|PMAK-[a-fA-F0-9-]{36,72}",
        prefilter_literals: &["PMAK-"],
        prefer_group_1: false,
        validator: RuleValidator::NonAlnumBoth,
    },
    RegexRuleSpec {
        id: "LINEAR_API_KEY",
        category: "payments_saas",
        pattern: r"lin_api_[A-Za-z0-9]{30,60}",
        prefilter_literals: &["lin_api_"],
        prefer_group_1: false,
        validator: RuleValidator::NonAlnumBoth,
    },
    RegexRuleSpec {
        id: "NOTION_API_TOKEN",
        category: "payments_saas",
        pattern: r"(?:ntn_[A-Za-z0-9]{32,64}|secret_[A-Za-z0-9]{38,52})",
        prefilter_literals: &["ntn_", "secret_"],
        prefer_group_1: false,
        validator: RuleValidator::NonAlnumBoth,
    },
    // Crypto, Auth & PII
    RegexRuleSpec {
        id: "JWT_TOKEN",
        category: "crypto_auth_pii",
        pattern: r"\beyJ[A-Za-z0-9_-]{6,8192}\.(?:[A-Za-z0-9_-]*\.[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]{8,}|[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{8,})",
        prefilter_literals: &["eyJ"],
        prefer_group_1: false,
        validator: RuleValidator::JwtHeader,
    },
    RegexRuleSpec {
        id: "PEM_PRIVATE_KEY",
        category: "crypto_auth_pii",
        pattern: r"(?s)-----BEGIN (?:RSA |EC |DSA |ENCRYPTED |PGP |PKCS8 |ED25519 |X25519 )?PRIVATE KEY(?: BLOCK)?-----(?:(?:[^-]|-{1,4}[^-]|-{5,}(?:[^-BE]|B[^E-]|BE[^G-]|BEG[^I-]|BEGI[^N-]|BEGIN[^ -]|E[^N-]|EN[^D-]|END[^ -]))*?-----END (?:RSA |EC |DSA |ENCRYPTED |PGP |PKCS8 |ED25519 |X25519 )?PRIVATE KEY(?: BLOCK)?-----|(?:\\+[rn]|[A-Za-z0-9+/=\r\n\t :,.@()_]|-{1,4}[A-Za-z0-9+/=\r\n\t :,.@()_\\]|-{5,}(?:[AC-Za-z0-9+/=\r\n\t :,.@()_\\]|B[^E-]|BE[^G-]|BEG[^I-]|BEGI[^N-]|BEGIN[^ -])){16,})",
        prefilter_literals: &["PRIVATE KEY"],
        prefer_group_1: false,
        validator: RuleValidator::PrivateKeyBlock,
    },
    RegexRuleSpec {
        id: "SSH_PUTTY_PRIVATE_KEY",
        category: "crypto_auth_pii",
        pattern: r"(?s)-----BEGIN OPENSSH PRIVATE KEY-----(?:(?:[^-]|-{1,4}[^-]|-{5,}(?:[^-BE]|B[^E-]|BE[^G-]|BEG[^I-]|BEGI[^N-]|BEGIN[^ -]|E[^N-]|EN[^D-]|END[^ -]))*?-----END OPENSSH PRIVATE KEY-----|(?:\\+[rn]|[A-Za-z0-9+/=\r\n\t :]|-{1,4}[A-Za-z0-9+/=\r\n\t :\\]|-{5,}(?:[AC-Za-z0-9+/=\r\n\t :\\]|B[^E-]|BE[^G-]|BEG[^I-]|BEGI[^N-]|BEGIN[^ -])){16,})|PuTTY-User-Key-File-[23]:\s*[A-Za-z0-9-]+(?:.*?(?:\r?\n|(?:\\+r)?\\+n)Private-MAC:\s*[0-9a-fA-F]+|(?:(?:\r?\n|(?:\\+r)?\\+n)[^\r\n\\]+){1,256})",
        prefilter_literals: &["PRIVATE KEY", "PuTTY-User-Key-File-"],
        prefer_group_1: false,
        validator: RuleValidator::PrivateKeyBlock,
    },
    RegexRuleSpec {
        id: "DB_URI_CREDENTIALS",
        category: "crypto_auth_pii",
        pattern: r#"(?i)\b(?:postgres(?:ql)?|mysql|mariadb|mongodb|redis|rediss|amqp|amqps|mssql|sqlserver|cockroachdb|clickhouse|neo4j|bolt)(?:\+[a-z0-9_.-]+)?://([^/\s:?#"'<>\\]*):([^/\s?#"'<>\\]+)@(?:\[[0-9a-fA-F:.]+\](?::\d+)?|[^/\s?#"'<>\\@,;\)\]\}`]+)"#,
        prefilter_literals: &["://"],
        prefer_group_1: false,
        validator: RuleValidator::DbUriPassword,
    },
    RegexRuleSpec {
        id: "URL_BASIC_AUTH_CREDENTIALS",
        category: "crypto_auth_pii",
        pattern: r#"(?i)\b(?:https?|ftps?|sftp|ssh|smtps?|ldaps?|git)://([^/\s:?#"'<>\\]*):([^/\s?#"'<>\\]+)@(?:\[[0-9a-fA-F:.]+\](?::\d+)?|[^/\s?#"'<>\\@,;\)\]\}`]+)"#,
        prefilter_literals: &["://"],
        prefer_group_1: false,
        validator: RuleValidator::DbUriPassword,
    },
    // Keep generic Authorization header lower priority than specific key prefixes.
    RegexRuleSpec {
        id: "AUTH_BEARER_BASIC_HEADER",
        category: "crypto_auth_pii",
        pattern: r#"(?i)\bAuthorization(?:\\*["'])?\s*[:=]\s*(?:\\*["'])?(?:Bearer|Basic|Token|ApiKey)\s+([A-Za-z0-9._~+/-]{16,}=*)"#,
        prefilter_literals: &["(?i-u)authorization"],
        prefer_group_1: true,
        validator: RuleValidator::Standard,
    },
];

fn compiled_rule_set() -> &'static CompiledRuleSet {
    static RULE_SET: OnceLock<CompiledRuleSet> = OnceLock::new();
    RULE_SET.get_or_init(|| {
        let mut lit_patterns: Vec<&'static str> = Vec::with_capacity(96);
        let mut prefilter_to_rule: Vec<usize> = Vec::with_capacity(96);
        let mut discord_bot_rule_idx = None;

        for (rule_idx, spec) in REGEX_SPECS.iter().enumerate() {
            if spec.prefilter_literals.is_empty() {
                debug_assert_eq!(spec.id, "DISCORD_BOT_TOKEN");
                discord_bot_rule_idx = Some(rule_idx);
            } else {
                for &lit in spec.prefilter_literals {
                    lit_patterns.push(lit);
                    prefilter_to_rule.push(rule_idx);
                }
            }
        }

        let prefilter = RegexSetBuilder::new(lit_patterns)
            .unicode(false)
            .build()
            .expect("all SecretFirewall literal prefilter patterns must compile");

        let rules = REGEX_SPECS
            .iter()
            .enumerate()
            .map(|(priority, spec)| CompiledRegexRule {
                id: spec.id,
                category: spec.category,
                priority,
                regex: Regex::new(spec.pattern)
                    .expect("all built-in SecretFirewall regex patterns must compile"),
                prefer_group_1: spec.prefer_group_1,
                validator: spec.validator,
            })
            .collect();

        CompiledRuleSet {
            prefilter,
            prefilter_to_rule,
            discord_bot_rule_idx,
            rules,
        }
    })
}

/// Returns `true` ONLY when `trimmed` is an exact ClipAegis redaction marker
/// such as `[REDACTED:DB_URI_PASSWORD]` or `[REDACTED:PEM_PRIVATE_KEY]` with no
/// surrounding secret bytes.
fn is_exact_redacted_marker(trimmed: &str) -> bool {
    let Some(inner) = trimmed
        .strip_prefix("[REDACTED:")
        .and_then(|s| s.strip_suffix(']'))
    else {
        return false;
    };
    !inner.is_empty()
        && inner.len() <= 64
        && inner
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
}

/// Returns `true` ONLY for balanced full-value template placeholders (`${VAR}`, `{{VAR}}`,
/// `<password>`, `{password}`). Never matches unbalanced prefixes like `{S3cr3tP4ss!99`
/// or high-entropy secrets containing punctuation/digits.
fn is_balanced_template_placeholder(trimmed: &str) -> bool {
    if let Some(inner) = trimmed.strip_prefix("${").and_then(|s| s.strip_suffix('}')) {
        if !inner.is_empty() && inner.len() <= 64 {
            let mut bytes = inner.bytes();
            if let Some(first) = bytes.next() {
                if (first.is_ascii_alphabetic() || first == b'_')
                    && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_')
                {
                    return true;
                }
            }
        }
        return false;
    }

    if let Some(inner) = trimmed
        .strip_prefix("{{")
        .and_then(|s| s.strip_suffix("}}"))
        .map(str::trim)
    {
        if !inner.is_empty() && inner.len() <= 64 {
            return inner
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'));
        }
        return false;
    }

    if let Some(inner) = trimmed.strip_prefix('{').and_then(|s| s.strip_suffix('}')) {
        if !inner.is_empty() && inner.len() <= 32 {
            let mut bytes = inner.bytes();
            if let Some(first) = bytes.next() {
                // Only pure alphabetic/underscore/hyphen template names like `{password}` or `{DB_PASS}`.
                if (first.is_ascii_alphabetic() || first == b'_')
                    && bytes.all(|b| b.is_ascii_alphabetic() || b == b'_' || b == b'-')
                {
                    return true;
                }
            }
        }
        return false;
    }

    if let Some(inner) = trimmed.strip_prefix('<').and_then(|s| s.strip_suffix('>')) {
        if !inner.is_empty() && inner.len() <= 40 {
            let mut bytes = inner.bytes();
            if let Some(first) = bytes.next() {
                if (first.is_ascii_alphabetic() || first == b'_')
                    && bytes.all(|b| b.is_ascii_alphabetic() || matches!(b, b'_' | b'-' | b' '))
                {
                    return true;
                }
            }
        }
        return false;
    }

    false
}

/// Returns `true` ONLY for exact canonical AWS documentation fixture values that
/// appear verbatim across official AWS docs/tutorials.
fn is_canonical_doc_fixture(rule_id: &str, val: &str) -> bool {
    let trimmed = val.trim().trim_matches(|c| c == '"' || c == '\'');
    match rule_id {
        "AWS_ACCESS_KEY_ID" => trimmed == "AKIAIOSFODNN7EXAMPLE",
        "AWS_SECRET_ACCESS_KEY" => {
            trimmed == "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
                || trimmed == r"wJalrXUtnFEMI\/K7MDENG\/bPxRfiCYEXAMPLEKEY"
        }
        _ => false,
    }
}

/// Returns `true` ONLY for exact shell env-var references like `$DB_PASS` or `$PGPASSWORD`
/// (pure uppercase letters + underscores, NO digits — so real passwords like `$P4SSW0RD_2026`
/// or `$uperS3cr3t!` are NEVER suppressed).
fn is_env_var_placeholder(trimmed: &str) -> bool {
    let Some(rest) = trimmed.strip_prefix('$') else {
        return false;
    };
    if rest.is_empty() || rest.len() > 40 {
        return false;
    }
    let lower = rest.to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "password"
            | "pass"
            | "passwd"
            | "pwd"
            | "secret"
            | "token"
            | "db_pass"
            | "db_password"
            | "db_pwd"
            | "pgpassword"
            | "mysql_password"
            | "redis_password"
            | "mongo_password"
            | "api_key"
            | "auth_token"
    ) {
        return true;
    }
    let mut chars = rest.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    (first.is_ascii_uppercase() || first == '_')
        && chars.all(|c| c.is_ascii_uppercase() || c == '_')
}

/// Returns `true` ONLY when a contextual/generic secret value is an exact full-value
/// dummy placeholder (never a substring match inside a real credential!).
fn is_exact_contextual_placeholder(rule_id: &str, val: &str) -> bool {
    let trimmed = val.trim().trim_matches(|c| c == '"' || c == '\'');
    if trimmed.is_empty()
        || is_canonical_doc_fixture(rule_id, trimmed)
        || is_exact_redacted_marker(trimmed)
        || is_balanced_template_placeholder(trimmed)
        || is_env_var_placeholder(trimmed)
    {
        return true;
    }

    let normalized: String = trimmed
        .chars()
        .map(|c| {
            if c == '-' {
                '_'
            } else {
                c.to_ascii_lowercase()
            }
        })
        .collect();

    matches!(
        normalized.as_str(),
        "redacted"
            | "example"
            | "example_key"
            | "example_token"
            | "example_secret"
            | "example_password"
            | "placeholder"
            | "changeme"
            | "change_me"
            | "replace_me"
            | "replaceme"
            | "your_api_key"
            | "your_api_key_here"
            | "your_token"
            | "your_token_here"
            | "your_secret"
            | "your_secret_here"
            | "your_password"
            | "your_password_here"
            | "insert_key"
            | "insert_key_here"
            | "insert_token"
            | "insert_secret"
            | "password"
            | "pass"
            | "passwd"
            | "pwd"
            | "secret"
            | "guest"
            | "none"
            | "null"
            | "xxxx"
            | "****"
            | "***"
    )
}

fn is_valid_db_password(pw: &str) -> bool {
    let trimmed = pw.trim();
    if trimmed.is_empty() {
        return false;
    }
    !is_exact_contextual_placeholder("DB_URI_CREDENTIALS", trimmed)
}

fn is_placeholder_azure_sas(slice: &str) -> bool {
    let lower = slice.to_ascii_lowercase();
    let Some(idx) = lower.find("sig=") else {
        return false;
    };
    let rest = &slice[idx + 4..];
    let sig_val = rest.split('&').next().unwrap_or(rest);
    is_exact_contextual_placeholder("AZURE_SAS_TOKEN", sig_val)
}

fn decode_base64url(input: &str) -> Option<Vec<u8>> {
    let clean = input.trim_end_matches('=');
    if clean.len() % 4 == 1 {
        return None;
    }

    let mut out = Vec::with_capacity((clean.len() * 3) / 4);
    let mut buf: u32 = 0;
    let mut bits: u8 = 0;

    for b in clean.bytes() {
        let sextet: u32 = match b {
            b'A'..=b'Z' => u32::from(b - b'A'),
            b'a'..=b'z' => u32::from(b - b'a' + 26),
            b'0'..=b'9' => u32::from(b - b'0' + 52),
            b'-' | b'+' => 62,
            b'_' | b'/' => 63,
            _ => return None,
        };
        buf = (buf << 6) | sextet;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xFF) as u8);
        }
    }

    Some(out)
}

fn is_valid_jwt(token: &str) -> bool {
    let parts: Vec<&str> = token.split('.').collect();
    let header_b64 = match parts.as_slice() {
        // 3-segment JWS: header.payload.signature
        [hdr, payload, sig] if payload.len() >= 4 && sig.len() >= 6 => *hdr,
        // 5-segment JWE: header.encrypted_key.iv.ciphertext.tag
        [hdr, _ek, iv, ct, tag] if iv.len() >= 6 && !ct.is_empty() && tag.len() >= 8 => *hdr,
        _ => return false,
    };

    let Some(header_bytes) = decode_base64url(header_b64) else {
        return false;
    };
    let Ok(json_val) = serde_json::from_slice::<serde_json::Value>(&header_bytes) else {
        return false;
    };
    let Some(obj) = json_val.as_object() else {
        return false;
    };

    let has_alg = obj.get("alg").and_then(|v| v.as_str()).is_some();
    let has_typ = obj.get("typ").and_then(|v| v.as_str()).is_some();
    let has_enc = obj.get("enc").and_then(|v| v.as_str()).is_some();
    if parts.len() == 5 {
        has_enc || has_alg
    } else {
        has_alg || has_typ || has_enc
    }
}

fn passes_luhn(digits: &[u8]) -> bool {
    let mut sum: u32 = 0;
    let mut double = false;
    for &d in digits.iter().rev() {
        let mut val = u32::from(d);
        if double {
            val *= 2;
            if val > 9 {
                val -= 9;
            }
        }
        sum += val;
        double = !double;
    }
    sum > 0 && sum.is_multiple_of(10)
}

fn has_valid_card_iin_and_length(digits: &[u8]) -> bool {
    let len = digits.len();
    if !(13..=19).contains(&len) {
        return false;
    }
    if digits.windows(2).all(|w| w[0] == w[1]) {
        return false;
    }

    let prefix_num = |n: usize| -> u32 {
        digits[..n]
            .iter()
            .fold(0u32, |acc, &d| acc * 10 + u32::from(d))
    };

    let p1 = digits[0];
    let p2 = prefix_num(2);
    let p3 = prefix_num(3);
    let p4 = prefix_num(4);
    let p6 = prefix_num(6);

    // Visa
    if p1 == 4 && matches!(len, 13 | 16 | 19) {
        return true;
    }
    // Mastercard
    if ((51..=55).contains(&p2) || (2221..=2720).contains(&p4)) && len == 16 {
        return true;
    }
    // American Express
    if (p2 == 34 || p2 == 37) && len == 15 {
        return true;
    }
    // Discover
    if (p4 == 6011 || p2 == 65 || (644..=649).contains(&p3) || (622_126..=622_925).contains(&p6))
        && (16..=19).contains(&len)
    {
        return true;
    }
    // JCB
    if (3528..=3589).contains(&p4) && (16..=19).contains(&len) {
        return true;
    }
    // Diners Club
    if ((300..=305).contains(&p3) || matches!(p2, 36 | 38 | 39)) && (14..=19).contains(&len) {
        return true;
    }
    // UnionPay
    if p2 == 62 && (16..=19).contains(&len) {
        return true;
    }
    // Maestro
    if (p2 == 50 || (56..=58).contains(&p2)) && (13..=19).contains(&len) {
        return true;
    }

    false
}

fn decimal_digit_value(ch: char) -> Option<u8> {
    match ch {
        '0'..='9' => Some(ch as u8 - b'0'),
        '\u{0660}'..='\u{0669}' => Some((ch as u32 - 0x0660) as u8),
        '\u{06F0}'..='\u{06F9}' => Some((ch as u32 - 0x06F0) as u8),
        _ => None,
    }
}

fn card_separator_kind(ch: char) -> Option<u8> {
    match ch {
        ' ' | '\u{00A0}' | '\u{2007}' | '\u{2009}' | '\u{202F}' | '\u{3000}' => Some(b' '),
        '-' | '\u{2010}'..='\u{2015}' | '\u{2212}' | '\u{FE63}' | '\u{FF0D}' => Some(b'-'),
        _ => None,
    }
}

fn is_card_neighbor_char(ch: char) -> bool {
    ch.is_ascii_alphanumeric() || matches!(ch, '_' | '/' | '.') || decimal_digit_value(ch).is_some()
}

fn is_card_neighbor_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'/' | b'.')
}

fn scan_credit_cards_ascii(bytes: &[u8]) -> Vec<(usize, usize)> {
    let mut results = Vec::new();
    let n = bytes.len();
    let mut i = 0usize;

    while i < n {
        if !bytes[i].is_ascii_digit() {
            i += 1;
            continue;
        }

        // Reject if immediately preceded by identifier/path/UUID characters.
        if i > 0 {
            let prev = bytes[i - 1];
            if is_card_neighbor_byte(prev)
                || (prev == b'-' && i >= 2 && is_card_neighbor_byte(bytes[i - 2]))
            {
                while i < n && bytes[i].is_ascii_digit() {
                    i += 1;
                }
                continue;
            }
        }

        let start_byte = i;
        let mut digits = [0u8; 20];
        let mut digit_count = 0usize;
        let mut cur_group_len = 0usize;
        let mut groups_valid = true;
        let mut separator: Option<u8> = None;
        let mut last_digit_end = start_byte;

        while i < n {
            let b = bytes[i];
            if b.is_ascii_digit() {
                if digit_count < digits.len() {
                    digits[digit_count] = b - b'0';
                }
                digit_count += 1;
                cur_group_len += 1;
                last_digit_end = i + 1;
                i += 1;
            } else if matches!(b, b' ' | b'-') {
                if i + 1 < n && bytes[i + 1].is_ascii_digit() {
                    if let Some(prev_sep) = separator {
                        if prev_sep != b {
                            break;
                        }
                    } else {
                        separator = Some(b);
                    }
                    if !(3..=6).contains(&cur_group_len) {
                        groups_valid = false;
                    }
                    cur_group_len = 0;
                    i += 1;
                } else {
                    break;
                }
            } else {
                break;
            }
        }
        if separator.is_some() && !(3..=6).contains(&cur_group_len) {
            groups_valid = false;
        }

        let mut valid_format = groups_valid && digit_count <= digits.len();

        // Reject if immediately followed by identifier/float/UUID continuation.
        if valid_format && last_digit_end < n {
            let next = bytes[last_digit_end];
            if is_card_neighbor_byte(next)
                || (next == b'-'
                    && last_digit_end + 1 < n
                    && is_card_neighbor_byte(bytes[last_digit_end + 1]))
            {
                valid_format = false;
            }
        }

        if valid_format
            && has_valid_card_iin_and_length(&digits[..digit_count])
            && passes_luhn(&digits[..digit_count])
        {
            results.push((start_byte, last_digit_end));
        }

        i = last_digit_end.max(start_byte + 1);
    }

    results
}

fn scan_credit_cards(text: &str) -> Vec<(usize, usize)> {
    if !has_at_least_n_digits(text, 13) {
        return Vec::new();
    }
    if text.is_ascii() {
        return scan_credit_cards_ascii(text.as_bytes());
    }

    let mut results = Vec::new();
    let len = text.len();
    let mut pos = 0usize;

    while pos < len {
        let Some(ch) = text[pos..].chars().next() else {
            break;
        };
        if decimal_digit_value(ch).is_none() {
            pos += ch.len_utf8();
            continue;
        }

        // Reject if immediately preceded by identifier/path/UUID characters.
        let mut prev_chars = text[..pos].chars().rev();
        if let Some(prev_ch) = prev_chars.next() {
            let blocked_left = is_card_neighbor_char(prev_ch)
                || (prev_ch == '-' && prev_chars.next().is_some_and(is_card_neighbor_char));
            if blocked_left {
                while pos < len {
                    let Some(c) = text[pos..].chars().next() else {
                        break;
                    };
                    if decimal_digit_value(c).is_some() {
                        pos += c.len_utf8();
                    } else {
                        break;
                    }
                }
                continue;
            }
        }

        let start_byte = pos;
        let mut digits = [0u8; 20];
        let mut digit_count = 0usize;
        let mut cur_group_len = 0usize;
        let mut groups_valid = true;
        let mut separator: Option<u8> = None;
        let mut last_digit_end = start_byte;

        while pos < len {
            let Some(cur_ch) = text[pos..].chars().next() else {
                break;
            };
            let cur_len = cur_ch.len_utf8();
            if let Some(d) = decimal_digit_value(cur_ch) {
                if digit_count < digits.len() {
                    digits[digit_count] = d;
                }
                digit_count += 1;
                cur_group_len += 1;
                last_digit_end = pos + cur_len;
                pos = last_digit_end;
            } else if let Some(sep_kind) = card_separator_kind(cur_ch) {
                let after_sep = pos + cur_len;
                if text[after_sep..]
                    .chars()
                    .next()
                    .and_then(decimal_digit_value)
                    .is_some()
                {
                    if let Some(prev_sep) = separator {
                        if prev_sep != sep_kind {
                            break;
                        }
                    } else {
                        separator = Some(sep_kind);
                    }
                    if !(3..=6).contains(&cur_group_len) {
                        groups_valid = false;
                    }
                    cur_group_len = 0;
                    pos = after_sep;
                } else {
                    break;
                }
            } else {
                break;
            }
        }
        if separator.is_some() && !(3..=6).contains(&cur_group_len) {
            groups_valid = false;
        }

        let mut valid_format = groups_valid && digit_count <= digits.len();

        // Reject if immediately followed by identifier/float/UUID continuation.
        if valid_format && last_digit_end < len {
            let mut next_chars = text[last_digit_end..].chars();
            if let Some(next_ch) = next_chars.next() {
                if is_card_neighbor_char(next_ch)
                    || (next_ch == '-' && next_chars.next().is_some_and(is_card_neighbor_char))
                {
                    valid_format = false;
                }
            }
        }

        if valid_format
            && has_valid_card_iin_and_length(&digits[..digit_count])
            && passes_luhn(&digits[..digit_count])
        {
            results.push((start_byte, last_digit_end));
        }

        pos = last_digit_end.max(start_byte + ch.len_utf8());
    }

    results
}

fn has_at_least_n_digits(text: &str, min_digits: usize) -> bool {
    let mut count = 0usize;
    if text.is_ascii() {
        for &b in text.as_bytes() {
            if b.is_ascii_digit() {
                count += 1;
                if count >= min_digits {
                    return true;
                }
            }
        }
        return false;
    }
    for ch in text.chars() {
        if ch.is_ascii_digit() || matches!(ch, '\u{0660}'..='\u{0669}' | '\u{06F0}'..='\u{06F9}') {
            count += 1;
            if count >= min_digits {
                return true;
            }
        }
    }
    false
}

fn scan_otp_6digit(text: &str) -> Vec<(usize, usize)> {
    // Fast-path: a 6-digit OTP requires at least 6 decimal digits (ASCII or Arabic-Indic).
    if !has_at_least_n_digits(text, 6) {
        return Vec::new();
    }

    static STANDALONE_RE: OnceLock<Regex> = OnceLock::new();
    static EN_CTX_RE: OnceLock<Regex> = OnceLock::new();
    static AR_CTX_RE: OnceLock<Regex> = OnceLock::new();

    let standalone = STANDALONE_RE
        .get_or_init(|| Regex::new(r"^\d{3}(?:[\s-]\d{3}|\d{3})$").expect("valid standalone OTP"));
    let en_ctx = EN_CTX_RE.get_or_init(|| {
        Regex::new(
            r#"(?i)\b((?:otp|2fa|totp|mfa|passcode)(?:\s+code)?|(?:verification|security|auth(?:entication)?|login|sign[-\s]?in|confirm(?:ation)?|one[-\s]?time|recovery|your)\s+code|code)["'`*]?\s*(?:is\s*[:=]?\s*|[:=]\s*|\s+)["'`*]{0,2}(\d{3}(?:[\s-]\d{3}|\d{3}))\b"#,
        )
        .expect("valid EN OTP regex")
    });
    let ar_ctx = AR_CTX_RE.get_or_init(|| {
        Regex::new(
            r"(?:رمز\s*(?:التحقق|التفعيل|الأمان|الامان|الدخول|المرور\s*المؤقت)|كود\s*(?:التحقق|التفعيل|الأمان|الامان))(?:\s+الخاص\s*(?:بك|بحسابك|بالمستخدم))?[\s:：=-]*(?:هو[\s:：=-]*)?(\d{3}(?:[\s-]\d{3}|\d{3}))\b",
        )
        .expect("valid AR OTP regex")
    });

    let mut out = Vec::new();

    let trimmed = text.trim();
    if !trimmed.is_empty() && standalone.is_match(trimmed) {
        let start = trimmed.as_ptr() as usize - text.as_ptr() as usize;
        out.push((start, start + trimmed.len()));
        return out;
    }

    let valid_digit_boundaries = |s: usize, e: usize| -> bool {
        if text[..s]
            .chars()
            .next_back()
            .is_some_and(|c| matches!(c, '#' | '-' | '.' | '/'))
        {
            return false;
        }
        if text[e..].chars().next().is_some_and(|c| {
            matches!(c, '-' | '/')
                || (c == '.'
                    && text[e + 1..]
                        .chars()
                        .next()
                        .is_some_and(|n| n.is_ascii_digit()))
        }) {
            return false;
        }
        true
    };

    for caps in en_ctx.captures_iter(text) {
        let Some(kw) = caps.get(1) else {
            continue;
        };
        let Some(code_match) = caps.get(2) else {
            continue;
        };

        // Guard bare `code` against benign programming/commerce contexts (`error code`, `product code`, `postal-code`, etc.).
        if kw.as_str().eq_ignore_ascii_case("code") {
            let prefix_window_start = kw.start().saturating_sub(32);
            let mut safe_start = prefix_window_start;
            while !text.is_char_boundary(safe_start) && safe_start < kw.start() {
                safe_start += 1;
            }
            let preceding = text[safe_start..kw.start()]
                .trim_end_matches(|c: char| c.is_whitespace() || matches!(c, '_' | '-' | ':' | '.'))
                .to_ascii_lowercase();
            let benign_prefix = [
                "error",
                "status",
                "exit",
                "return",
                "zip",
                "postal",
                "country",
                "area",
                "color",
                "colour",
                "http",
                "hash",
                "byte",
                "char",
                "op",
                "source",
                "product",
                "coupon",
                "promo",
                "discount",
                "voucher",
                "referral",
                "order",
                "item",
                "sku",
                "part",
                "model",
                "serial",
                "batch",
                "lot",
                "tracking",
                "airport",
                "currency",
                "language",
                "state",
                "region",
                "branch",
                "sort",
                "routing",
                "swift",
                "bic",
                "hex",
                "rgb",
                "css",
                "ansi",
                "ascii",
                "unicode",
                "bar",
                "qr",
                "project",
                "ticket",
                "ref",
                "reference",
                "line",
            ]
            .iter()
            .any(|w| {
                preceding.ends_with(w)
                    && (preceding.len() == w.len()
                        || !preceding.as_bytes()[preceding.len() - w.len() - 1]
                            .is_ascii_alphanumeric())
            });
            if benign_prefix {
                continue;
            }
        }

        if valid_digit_boundaries(code_match.start(), code_match.end()) {
            out.push((code_match.start(), code_match.end()));
        }
    }

    for caps in ar_ctx.captures_iter(text) {
        if let Some(code_match) = caps.get(1) {
            if valid_digit_boundaries(code_match.start(), code_match.end()) {
                out.push((code_match.start(), code_match.end()));
            }
        }
    }

    out
}

/// Builds a non-disclosing masked preview for UI alert banners.
///
/// Only well-known static, public vendor prefixes (carrying zero secret entropy)
/// are preserved; prefixless keys, BIP-39 seed phrases (whose first 4 characters
/// uniquely identify word #1), payment card digits, and auth headers return `"[REDACTED]"`.
pub(crate) fn build_masked_preview_for_rule(rule_id: &str, raw: &str) -> String {
    if rule_id == "DB_URI_CREDENTIALS" || rule_id == "URL_BASIC_AUTH_CREDENTIALS" {
        if let Some(idx) = raw.find("://") {
            let scheme = &raw[..idx];
            if !scheme.is_empty()
                && scheme.len() <= 16
                && scheme
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
            {
                return format!("{scheme}://***");
            }
        }
        return "[REDACTED]".to_string();
    }

    if matches!(
        rule_id,
        "BIP39_SEED_PHRASE"
            | "CREDIT_CARD_LUHN"
            | "AUTH_BEARER_BASIC_HEADER"
            | "AWS_SECRET_ACCESS_KEY"
            | "OTP_6DIGIT"
    ) {
        return "[REDACTED]".to_string();
    }

    const PUBLIC_VENDOR_PREFIXES: &[&str] = &[
        "-----BEGIN ",
        "github_pat_",
        "sk-svcacct-",
        "sk-admin-",
        "sk-proj-",
        "sk-ant-",
        "sk_live_",
        "sk_test_",
        "rk_live_",
        "rk_test_",
        "pk_live_",
        "pk_test_",
        "whsec_",
        "glpat-",
        "gldt-",
        "glrt-",
        "gloas-",
        "glft-",
        "dop_v1_",
        "doo_v1_",
        "dor_v1_",
        "pypi-",
        "ghp_",
        "gho_",
        "ghu_",
        "ghs_",
        "ghr_",
        "npm_",
        "hf_",
        "gsk_",
        "xai-",
        "pplx-",
        "r8_",
        "AIza",
        "ya29.",
        "AKIA",
        "ASIA",
        "AGPA",
        "AIDA",
        "AROA",
        "AIPA",
        "ANPA",
        "ANVA",
        "xoxb-",
        "xoxp-",
        "xoxa-",
        "xoxr-",
        "xoxs-",
        "SG.",
        "eyJ",
    ];

    for prefix in PUBLIC_VENDOR_PREFIXES {
        if raw.starts_with(prefix) {
            return format!("{prefix}***");
        }
    }

    "[REDACTED]".to_string()
}

#[derive(Clone)]
struct RawCandidate {
    rule_id: &'static str,
    category: &'static str,
    priority: usize,
    start: usize,
    end: usize,
}

pub(crate) fn is_stealth_smuggling_char(ch: char) -> bool {
    matches!(
        ch,
        '\u{0000}'..='\u{0008}'
            | '\u{000B}'
            | '\u{000C}'
            | '\u{000E}'..='\u{001F}'
            | '\u{007F}'..='\u{009F}'
            | '\u{00AD}'
            | '\u{034F}'
            | '\u{061C}'
            | '\u{180B}'..='\u{180E}'
            | '\u{200B}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2060}'..='\u{206F}'
            | '\u{FE00}'..='\u{FE0F}'
            | '\u{FEFF}'
            | '\u{E0000}'..='\u{E007F}'
            | '\u{E0100}'..='\u{E01EF}'
    )
}

/// Maps Unicode fullwidth ASCII, Mathematical Alphanumeric Symbols (NFKC Latin/digits),
/// Unicode dashes/spaces/punctuation, and single-letter Cyrillic/Greek/Armenian/Latin
/// confusables (UTS #39) to their ASCII equivalent so homoglyph obfuscation cannot
/// bypass secret detectors or path scrubbers.
/// Deliberately leaves Arabic script characters untouched (digits handled separately).
pub(crate) fn fold_confusable_to_ascii(ch: char) -> Option<char> {
    if ch.is_ascii() {
        return None;
    }
    let cp = ch as u32;
    // Fullwidth ASCII (`！`..`～`)
    if (0xFF01..=0xFF5E).contains(&cp) {
        return Some((cp - 0xFEE0) as u8 as char);
    }
    // Unicode Mathematical Alphanumeric Symbols (13 Latin styles x 52 letters)
    if (0x1D400..=0x1D6A3).contains(&cp) {
        let offset = (cp - 0x1D400) % 52;
        return Some(if offset < 26 {
            (b'A' + offset as u8) as char
        } else {
            (b'a' + (offset - 26) as u8) as char
        });
    }
    // Unicode Mathematical Alphanumeric Digits (5 styles x 10 digits)
    if (0x1D7CE..=0x1D7FF).contains(&cp) {
        return Some((b'0' + ((cp - 0x1D7CE) % 10) as u8) as char);
    }
    match ch {
        '\u{2010}'..='\u{2015}' | '\u{2212}' | '\u{FE58}' | '\u{FE63}' => Some('-'),
        '\u{FE33}' | '\u{FE34}' | '\u{FE4D}'..='\u{FE4F}' => Some('_'),
        '\u{00A0}'
        | '\u{1680}'
        | '\u{2000}'..='\u{200A}'
        | '\u{202F}'
        | '\u{205F}'
        | '\u{3000}' => Some(' '),
        '\u{2044}' | '\u{2215}' => Some('/'),
        '\u{2216}' | '\u{FE68}' => Some('\\'),
        '\u{2024}' => Some('.'),
        '\u{2236}' | '\u{FE55}' => Some(':'),
        // Letterlike Symbol NFKC holes for Mathematical Script/Fraktur/Double-Struck/Italic
        '\u{2102}' | '\u{212D}' => Some('C'),
        '\u{210A}' => Some('g'),
        '\u{210B}' | '\u{210C}' | '\u{210D}' => Some('H'),
        '\u{210E}' => Some('h'),
        '\u{2110}' | '\u{2111}' => Some('I'),
        '\u{2112}' => Some('L'),
        '\u{2115}' => Some('N'),
        '\u{2119}' => Some('P'),
        '\u{211A}' => Some('Q'),
        '\u{211B}' | '\u{211C}' | '\u{211D}' => Some('R'),
        '\u{2124}' | '\u{2128}' => Some('Z'),
        '\u{212C}' => Some('B'),
        '\u{212F}' => Some('e'),
        '\u{2130}' => Some('E'),
        '\u{2131}' => Some('F'),
        '\u{2133}' => Some('M'),
        '\u{2134}' => Some('o'),
        // Cyrillic, Greek, Roman & Latin-Ext uppercase homoglyphs (UTS #39)
        '\u{0410}' | '\u{0391}' | '\u{1D00}' => Some('A'),
        '\u{0412}' | '\u{0392}' => Some('B'),
        '\u{0421}' | '\u{1D04}' | '\u{216D}' => Some('C'),
        '\u{0500}' | '\u{1D05}' | '\u{216E}' => Some('D'),
        '\u{0415}' | '\u{0395}' | '\u{1D07}' => Some('E'),
        '\u{0262}' => Some('G'),
        '\u{041D}' | '\u{0397}' | '\u{04BA}' | '\u{029C}' => Some('H'),
        '\u{0406}' | '\u{0399}' | '\u{04C0}' | '\u{026A}' | '\u{2160}' => Some('I'),
        '\u{0408}' | '\u{1D0A}' => Some('J'),
        '\u{041A}' | '\u{039A}' | '\u{1D0B}' => Some('K'),
        '\u{029F}' | '\u{216C}' => Some('L'),
        '\u{041C}' | '\u{039C}' | '\u{1D0D}' | '\u{216F}' => Some('M'),
        '\u{039D}' | '\u{0274}' => Some('N'),
        '\u{041E}' | '\u{039F}' | '\u{1D0F}' => Some('O'),
        '\u{0420}' | '\u{03A1}' | '\u{1D18}' => Some('P'),
        '\u{051A}' => Some('Q'),
        '\u{0280}' => Some('R'),
        '\u{0405}' => Some('S'),
        '\u{0422}' | '\u{03A4}' | '\u{1D1B}' => Some('T'),
        '\u{1D1C}' => Some('U'),
        '\u{1D20}' | '\u{2164}' => Some('V'),
        '\u{051C}' | '\u{1D21}' => Some('W'),
        '\u{0425}' | '\u{03A7}' | '\u{2169}' => Some('X'),
        '\u{04AE}' | '\u{03A5}' | '\u{028F}' => Some('Y'),
        '\u{0396}' | '\u{1D22}' => Some('Z'),
        // Cyrillic, Greek, Armenian, Roman & Latin-Ext lowercase homoglyphs (UTS #39)
        '\u{0430}' | '\u{03B1}' => Some('a'),
        '\u{0441}' | '\u{04AB}' => Some('c'),
        '\u{0501}' => Some('d'),
        '\u{0435}' | '\u{03B5}' => Some('e'),
        '\u{0261}' => Some('g'),
        '\u{04BB}' | '\u{0570}' => Some('h'),
        '\u{0456}' | '\u{03B9}' | '\u{0131}' | '\u{2170}' => Some('i'),
        '\u{0458}' => Some('j'),
        '\u{043A}' | '\u{03BA}' => Some('k'),
        '\u{04CF}' | '\u{217C}' => Some('l'),
        '\u{217F}' => Some('m'),
        '\u{0578}' => Some('n'),
        '\u{043E}' | '\u{03BF}' | '\u{0585}' => Some('o'),
        '\u{0440}' | '\u{03C1}' => Some('p'),
        '\u{051B}' => Some('q'),
        '\u{0455}' => Some('s'),
        '\u{03C5}' | '\u{057D}' => Some('u'),
        '\u{03BD}' | '\u{0475}' => Some('v'),
        '\u{051D}' => Some('w'),
        '\u{0445}' | '\u{03C7}' => Some('x'),
        '\u{0443}' => Some('y'),
        _ => None,
    }
}

pub(crate) fn has_stealth_or_confusable(text: &str) -> bool {
    if text.is_ascii() {
        return text
            .as_bytes()
            .iter()
            .any(|&b| (b < 0x20 && !matches!(b, b'\t' | b'\n' | b'\r')) || b == 0x7F);
    }
    text.chars()
        .any(|c| is_stealth_smuggling_char(c) || fold_confusable_to_ascii(c).is_some())
}

#[derive(Clone, Copy)]
pub(crate) struct ViewSeg {
    view_start: usize,
    view_end: usize,
    orig_start: usize,
    orig_end: usize,
    identity: bool,
}

pub(crate) struct MappedView {
    pub(crate) text: String,
    segs: Vec<ViewSeg>,
}

impl MappedView {
    fn new(cap: usize) -> Self {
        Self {
            text: String::with_capacity(cap),
            segs: Vec::new(),
        }
    }

    fn push_identity(&mut self, orig_start: usize, slice: &str) {
        if slice.is_empty() {
            return;
        }
        let view_start = self.text.len();
        self.text.push_str(slice);
        let view_end = self.text.len();
        let orig_end = orig_start + slice.len();
        if let Some(last) = self.segs.last_mut() {
            if last.identity && last.view_end == view_start && last.orig_end == orig_start {
                last.view_end = view_end;
                last.orig_end = orig_end;
                return;
            }
        }
        self.segs.push(ViewSeg {
            view_start,
            view_end,
            orig_start,
            orig_end,
            identity: true,
        });
    }

    fn push_mapped_char(&mut self, orig_start: usize, orig_end: usize, ch: char) {
        let view_start = self.text.len();
        self.text.push(ch);
        let view_end = self.text.len();
        self.segs.push(ViewSeg {
            view_start,
            view_end,
            orig_start,
            orig_end,
            identity: false,
        });
    }

    pub(crate) fn map_span(&self, view_start: usize, view_end: usize) -> Option<(usize, usize)> {
        if view_start >= view_end || view_end > self.text.len() || self.segs.is_empty() {
            return None;
        }
        let s_idx = self.segs.partition_point(|seg| seg.view_end <= view_start);
        let start_seg = self.segs.get(s_idx)?;
        if view_start < start_seg.view_start || view_start >= start_seg.view_end {
            return None;
        }
        let orig_start = if start_seg.identity {
            start_seg.orig_start + (view_start - start_seg.view_start)
        } else {
            start_seg.orig_start
        };

        let last_byte = view_end - 1;
        let e_idx = self.segs.partition_point(|seg| seg.view_end <= last_byte);
        let end_seg = self.segs.get(e_idx)?;
        if last_byte < end_seg.view_start || last_byte >= end_seg.view_end {
            return None;
        }
        let orig_end = if end_seg.identity {
            end_seg.orig_start + (view_end - end_seg.view_start)
        } else {
            end_seg.orig_end
        };

        (orig_start < orig_end).then_some((orig_start, orig_end))
    }
}

enum DecodedJsonUnicode {
    Strip,
    Emit(char),
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn parse_4_hex_json_escape(bytes: &[u8]) -> Option<DecodedJsonUnicode> {
    if bytes.len() < 4 {
        return None;
    }
    let mut val = 0u32;
    for &b in &bytes[..4] {
        let d = u32::from(hex_nibble(b)?);
        val = (val << 4) | d;
    }
    let ch = char::from_u32(val)?;
    if is_stealth_smuggling_char(ch) {
        return Some(DecodedJsonUnicode::Strip);
    }
    if let Some(folded) = fold_confusable_to_ascii(ch) {
        return Some(DecodedJsonUnicode::Emit(folded));
    }
    if (0x20..=0x7E).contains(&val) || matches!(val, 0x09 | 0x0A | 0x0D) {
        Some(DecodedJsonUnicode::Emit(ch))
    } else {
        None
    }
}

fn parse_2_hex_percent_escape(bytes: &[u8]) -> Option<DecodedJsonUnicode> {
    if bytes.len() < 2 {
        return None;
    }
    let hi = hex_nibble(bytes[0])?;
    let lo = hex_nibble(bytes[1])?;
    let val = (hi << 4) | lo;
    if (val < 0x20 && !matches!(val, b'\t' | b'\n' | b'\r')) || val == 0x7F {
        return Some(DecodedJsonUnicode::Strip);
    }
    if (0x20..=0x7E).contains(&val) || matches!(val, b'\t' | b'\n' | b'\r') {
        Some(DecodedJsonUnicode::Emit(val as char))
    } else {
        None
    }
}

/// Returns the byte length of a well-formed ANSI CSI (`\x1b\[[0-9:;<=>?]*[ -/]*[@-~]`) or
/// bounded ANSI OSC (`\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)`) escape sequence starting at `bytes[0] == 0x1B`.
/// Returns `None` for unclosed sequences so an attacker cannot hide trailing secrets behind `\x1b]`.
fn ansi_escape_sequence_len(bytes: &[u8]) -> Option<usize> {
    const MAX_OSC_BYTES: usize = 4096;
    if bytes.len() < 2 || bytes[0] != 0x1B {
        return None;
    }
    match bytes[1] {
        b'[' => {
            let mut j = 2usize;
            while j < bytes.len() && (0x30..=0x3F).contains(&bytes[j]) {
                j += 1;
            }
            while j < bytes.len() && (0x20..=0x2F).contains(&bytes[j]) {
                j += 1;
            }
            if j < bytes.len() && (0x40..=0x7E).contains(&bytes[j]) {
                Some(j + 1)
            } else {
                None
            }
        }
        b']' => {
            let limit = bytes.len().min(MAX_OSC_BYTES);
            let mut j = 2usize;
            while j < limit {
                if bytes[j] == 0x07 {
                    return Some(j + 1);
                }
                if bytes[j] == 0x1B && j + 1 < bytes.len() && bytes[j + 1] == b'\\' {
                    return Some(j + 2);
                }
                if bytes[j] == 0x1B {
                    return None;
                }
                j += 1;
            }
            None
        }
        _ => None,
    }
}

/// Builds a sparse-mapped view with ANSI CSI/OSC and stealth characters stripped,
/// homoglyphs/fullwidth/math/dashes folded to ASCII, and optionally JSON/shell/PowerShell/URL
/// escapes (`\n`, `\r`, `\t`, `\/`, `\\+"`, `\uXXXX`, `\<newline>`, `` `<newline> ``, `%XX`)
/// decoded back to ASCII.
pub(crate) fn build_normalized_view(text: &str, decode_escapes: bool) -> MappedView {
    let mut view = MappedView::new(text.len());
    let bytes = text.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;

    while i < len {
        // Strip ANSI CSI / OSC escape sequences while preserving exact original span mapping
        // so terminal-colored or OSC-hyperlink-split secrets are detected by `scan_secrets`.
        if bytes[i] == 0x1B {
            if let Some(esc_len) = ansi_escape_sequence_len(&bytes[i..]) {
                i += esc_len;
                continue;
            }
        }

        if decode_escapes && bytes[i] == b'`' {
            // PowerShell backtick line continuation (`` ` `` + `\n` or `\r\n`): join split token!
            if i + 1 < len && bytes[i + 1] == b'\n' {
                i += 2;
                continue;
            }
            if i + 2 < len && bytes[i + 1] == b'\r' && bytes[i + 2] == b'\n' {
                i += 3;
                continue;
            }
        }

        if decode_escapes && bytes[i] == b'%' && i + 3 <= len {
            match parse_2_hex_percent_escape(&bytes[i + 1..i + 3]) {
                Some(DecodedJsonUnicode::Strip) => {
                    i += 3;
                    continue;
                }
                Some(DecodedJsonUnicode::Emit(decoded)) => {
                    view.push_mapped_char(i, i + 3, decoded);
                    i += 3;
                    continue;
                }
                None => {}
            }
        }

        if decode_escapes && bytes[i] == b'\\' {
            // Count consecutive backslashes so single-, double-, or N-escaped JSON tokens decode cleanly.
            let mut bs_end = i;
            while bs_end < len && bytes[bs_end] == b'\\' {
                bs_end += 1;
            }
            let bs_count = bs_end - i;

            // Shell line continuation (`\` immediately before `\n` or `\r\n`): join split token!
            if bs_count == 1 && bs_end < len {
                if bytes[bs_end] == b'\n' {
                    i = bs_end + 1;
                    continue;
                }
                if bytes[bs_end] == b'\r' && bs_end + 1 < len && bytes[bs_end + 1] == b'\n' {
                    i = bs_end + 2;
                    continue;
                }
            }

            if bs_end < len {
                match bytes[bs_end] {
                    b'"' => {
                        view.push_mapped_char(i, bs_end + 1, '"');
                        i = bs_end + 1;
                        continue;
                    }
                    b'\'' if bs_count == 1 => {
                        view.push_mapped_char(i, bs_end + 1, '\'');
                        i = bs_end + 1;
                        continue;
                    }
                    b'/' => {
                        view.push_mapped_char(i, bs_end + 1, '/');
                        i = bs_end + 1;
                        continue;
                    }
                    b'n' => {
                        view.push_mapped_char(i, bs_end + 1, '\n');
                        i = bs_end + 1;
                        continue;
                    }
                    b'r' => {
                        view.push_mapped_char(i, bs_end + 1, '\r');
                        i = bs_end + 1;
                        continue;
                    }
                    b't' => {
                        view.push_mapped_char(i, bs_end + 1, '\t');
                        i = bs_end + 1;
                        continue;
                    }
                    b'u' | b'U' if bs_end + 5 <= len => {
                        let esc_start = if bs_count >= 3 && bs_count % 2 == 1 {
                            view.push_identity(i, &text[i..bs_end - 1]);
                            bs_end - 1
                        } else {
                            i
                        };
                        match parse_4_hex_json_escape(&bytes[bs_end + 1..bs_end + 5]) {
                            Some(DecodedJsonUnicode::Strip) => {
                                i = bs_end + 5;
                                continue;
                            }
                            Some(DecodedJsonUnicode::Emit(decoded)) => {
                                view.push_mapped_char(esc_start, bs_end + 5, decoded);
                                i = bs_end + 5;
                                continue;
                            }
                            None => {
                                if esc_start > i {
                                    view.push_identity(esc_start, &text[esc_start..bs_end]);
                                    i = bs_end;
                                    continue;
                                }
                            }
                        }
                    }
                    _ => {}
                }
            }

            view.push_identity(i, &text[i..bs_end]);
            i = bs_end;
            continue;
        }

        let Some(ch) = text[i..].chars().next() else {
            break;
        };
        let ch_len = ch.len_utf8();
        if is_stealth_smuggling_char(ch) {
            i += ch_len;
            continue;
        }
        if let Some(ascii) = fold_confusable_to_ascii(ch) {
            view.push_mapped_char(i, i + ch_len, ascii);
            i += ch_len;
            continue;
        }
        view.push_identity(i, &text[i..i + ch_len]);
        i += ch_len;
    }

    view
}

fn has_non_alnum_left(text: &str, start: usize) -> bool {
    if start == 0 {
        return true;
    }
    !text.as_bytes()[start - 1].is_ascii_alphanumeric()
}

fn has_non_alnum_right(text: &str, end: usize) -> bool {
    if end >= text.len() {
        return true;
    }
    !text.as_bytes()[end].is_ascii_alphanumeric()
}

/// Right boundary for uppercase-only fixed-length AWS key IDs (`AKIA`/`ASIA` + 16 `[0-9A-Z]`):
/// rejects continuation into longer uppercase/digit identifiers (e.g. `ASIAPACIFICCONFERENCE`),
/// while still catching lowercase suffixes like `AKIAIOSFODNN7REALKEYprod`.
fn has_non_upper_digit_right(text: &str, end: usize) -> bool {
    if end >= text.len() {
        return true;
    }
    let next = text.as_bytes()[end];
    !next.is_ascii_uppercase() && !next.is_ascii_digit()
}

/// Strips literal whitespace and JSON-escaped `\n`/`\r` from a private-key body segment
/// so we can check whether the ENTIRE body is strictly an exact `[REDACTED:...]` placeholder.
fn strip_key_body_separators(raw_body: &str) -> String {
    let mut out = String::with_capacity(raw_body.len());
    let bytes = raw_body.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            let mut bs_end = i;
            while bs_end < bytes.len() && bytes[bs_end] == b'\\' {
                bs_end += 1;
            }
            if bs_end < bytes.len() && matches!(bytes[bs_end], b'n' | b'r' | b't') {
                i = bs_end + 1;
                continue;
            }
        }
        let Some(ch) = raw_body[i..].chars().next() else {
            break;
        };
        if !ch.is_whitespace() {
            out.push(ch);
        }
        i += ch.len_utf8();
    }
    out
}

/// Validates and optionally narrows a `RuleValidator::PrivateKeyBlock` match (PEM, OpenSSH,
/// PuTTY, or GCP service-account `private_key`).
///
/// Never drops a block merely because `[REDACTED:` appears as a substring inside or before it:
/// - Narrows unclosed PuTTY header poisoning (`PuTTY-User-Key-File-...\n[REDACTED:x]\nPuTTY-User-Key-File-...`)
///   to the real key block.
/// - Inspects BOTH the body between header/footer AND any trailing material after `-----END ...-----`
///   (e.g. inside a JSON `"private_key"` string), skipping ONLY when the entire value contains zero
///   key material (empty or strictly a single exact `[REDACTED:...]` marker with empty trailing tail).
fn validate_and_narrow_private_key_block(
    start: usize,
    end: usize,
    slice: &str,
) -> Option<(usize, usize)> {
    let mut adj_start = start;
    let mut block = slice;

    // If an unclosed `PuTTY-User-Key-File-` header with a fake `[REDACTED:...]` marker preceded
    // a real PuTTY key, narrow `start` to the real key block so the real key is cleanly redacted.
    if block.starts_with("PuTTY-User-Key-File-") {
        if let Some(next_rel) = block[1..].rfind("PuTTY-User-Key-File-") {
            let split_at = 1 + next_rel;
            let prefix = &block[..split_at];
            let prefix_body = prefix
                .find('\n')
                .or_else(|| prefix.find("\\n"))
                .map_or("", |idx| &prefix[idx..]);
            let cleaned_prefix = strip_key_body_separators(prefix_body);
            if cleaned_prefix.is_empty() || is_exact_redacted_marker(&cleaned_prefix) {
                adj_start += split_at;
                block = &block[split_at..];
            }
        }
    }

    // Extract the inner body between the BEGIN header line and optional END footer line,
    // plus any trailing material after the first `-----END ...-----` footer (e.g. inside a
    // GCP JSON `"private_key"` string value).
    let (body, trailing) = if let Some(begin_pos) = block.find("-----BEGIN ") {
        let after_begin = &block[begin_pos + 11..];
        let header_end = after_begin.find("-----")?;
        let after_header = &after_begin[header_end + 5..];
        match after_header.find("-----END ") {
            Some(end_pos) => {
                let before_footer = &after_header[..end_pos];
                let after_end_tag = &after_header[end_pos + 9..];
                let after_footer = match after_end_tag.find("-----") {
                    Some(footer_end) => after_end_tag[footer_end + 5..].trim_end_matches('"'),
                    None => after_end_tag.trim_end_matches('"'),
                };
                (before_footer, after_footer)
            }
            None => (after_header.trim_end_matches('"'), ""),
        }
    } else if block.starts_with("PuTTY-User-Key-File-") {
        let b = block
            .find('\n')
            .or_else(|| block.find("\\n"))
            .map_or("", |idx| &block[idx..]);
        (b, "")
    } else {
        (block, "")
    };

    let cleaned_trailing = strip_key_body_separators(trailing);
    if !cleaned_trailing.is_empty() {
        return Some((adj_start, end));
    }

    let cleaned = strip_key_body_separators(body);
    if cleaned.is_empty() || is_exact_redacted_marker(&cleaned) {
        return None;
    }

    Some((adj_start, end))
}

fn run_compiled_regex_rule(
    rule: &CompiledRegexRule,
    text: &str,
    candidates: &mut Vec<RawCandidate>,
) {
    if rule.validator == RuleValidator::DbUriPassword && !text.as_bytes().contains(&b'@') {
        return;
    }

    if rule.prefer_group_1 || rule.validator == RuleValidator::DbUriPassword {
        for caps in rule.regex.captures_iter(text) {
            let Some(full) = caps.get(0) else {
                continue;
            };
            if rule.validator == RuleValidator::DbUriPassword {
                let Some(pw) = caps.get(2) else {
                    continue;
                };
                if !is_valid_db_password(pw.as_str()) {
                    continue;
                }
                candidates.push(RawCandidate {
                    rule_id: rule.id,
                    category: rule.category,
                    priority: rule.priority,
                    start: full.start(),
                    end: full.end(),
                });
                continue;
            }

            let chosen = caps.get(1).unwrap_or(full);
            if is_exact_contextual_placeholder(rule.id, chosen.as_str()) {
                continue;
            }
            candidates.push(RawCandidate {
                rule_id: rule.id,
                category: rule.category,
                priority: rule.priority,
                start: chosen.start(),
                end: chosen.end(),
            });
        }
    } else {
        for mat in rule.regex.find_iter(text) {
            let mut start = mat.start();
            let mut end = mat.end();
            if matches!(
                rule.validator,
                RuleValidator::NonAlnumLeft
                    | RuleValidator::NonAlnumBoth
                    | RuleValidator::AwsKeyBoundary
            ) && !has_non_alnum_left(text, start)
            {
                continue;
            }
            if rule.validator == RuleValidator::NonAlnumBoth && !has_non_alnum_right(text, end) {
                continue;
            }
            if rule.validator == RuleValidator::AwsKeyBoundary
                && !has_non_upper_digit_right(text, end)
            {
                continue;
            }
            let slice = mat.as_str();
            if rule.validator == RuleValidator::PrivateKeyBlock {
                let Some((adj_start, adj_end)) =
                    validate_and_narrow_private_key_block(start, end, slice)
                else {
                    continue;
                };
                start = adj_start;
                end = adj_end;
            } else if rule.validator == RuleValidator::AzureSasSig {
                if is_placeholder_azure_sas(slice) {
                    continue;
                }
            } else if is_canonical_doc_fixture(rule.id, slice)
                || is_exact_redacted_marker(slice.trim())
            {
                continue;
            }
            if rule.validator == RuleValidator::JwtHeader && !is_valid_jwt(slice) {
                continue;
            }
            candidates.push(RawCandidate {
                rule_id: rule.id,
                category: rule.category,
                priority: rule.priority,
                start,
                end,
            });
        }
    }
}

fn is_base64url_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'-'
}

fn is_base64_candidate_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'-' | b'_' | b'=')
}

/// Strictly decodes a standard (`+/`) or URL-safe (`-_`) Base64 candidate token without mixing
/// alphabets, returning `None` if malformed, non-UTF-8, or containing binary control bytes.
fn decode_base64_utf8_candidate(token: &str) -> Option<String> {
    let bytes = token.as_bytes();
    if bytes.len() < 32 {
        return None;
    }
    // Skip pure hex strings (SHA-256 hashes, git commits) and pure alphabetic words.
    if bytes.iter().all(|b| b.is_ascii_hexdigit()) || bytes.iter().all(|b| b.is_ascii_alphabetic())
    {
        return None;
    }

    let mut has_std = false;
    let mut has_url = false;
    let mut pad_count = 0usize;
    let mut saw_pad = false;
    for &b in bytes {
        if b == b'=' {
            saw_pad = true;
            pad_count += 1;
            if pad_count > 2 {
                return None;
            }
            continue;
        }
        if saw_pad {
            return None;
        }
        if b == b'+' || b == b'/' {
            has_std = true;
        } else if b == b'-' || b == b'_' {
            has_url = true;
        }
    }
    if has_std && has_url {
        return None;
    }

    let decoded = decode_base64url(token)?;
    if decoded.len() < 16 {
        return None;
    }
    // Reject binary blobs containing disallowed ASCII control bytes (keeps \t, \n, \r).
    if decoded
        .iter()
        .any(|&b| (b < 0x20 && !matches!(b, b'\t' | b'\n' | b'\r')) || b == 0x7F)
    {
        return None;
    }
    String::from_utf8(decoded).ok()
}

/// Bounded depth-1 Base64 candidate decode-and-rescan for Kubernetes `Secret` YAML,
/// Docker auth configs, and `.env` blobs. Strictly bounded in token count and decoded bytes
/// to guarantee linear time and zero DoS amplification.
fn scan_base64_encoded_secrets(text: &str, candidates: &mut Vec<RawCandidate>) {
    const MIN_B64_TOKEN_BYTES: usize = 32;
    const MAX_B64_TOKEN_BYTES: usize = 16 * 1024;
    const MAX_B64_CANDIDATES: usize = 256;
    const MAX_B64_TOTAL_DECODED_BYTES: usize = 256 * 1024;

    let bytes = text.as_bytes();
    let len = bytes.len();
    if len < MIN_B64_TOKEN_BYTES {
        return;
    }

    let existing_spans: Vec<(usize, usize)> = candidates.iter().map(|c| (c.start, c.end)).collect();

    let mut decoded_tokens = 0usize;
    let mut total_decoded_bytes = 0usize;
    let mut i = 0usize;

    while i < len
        && decoded_tokens < MAX_B64_CANDIDATES
        && total_decoded_bytes < MAX_B64_TOTAL_DECODED_BYTES
    {
        if !is_base64_candidate_byte(bytes[i]) {
            i += 1;
            continue;
        }
        let tok_start = i;
        while i < len && is_base64_candidate_byte(bytes[i]) {
            i += 1;
        }
        let tok_end = i;
        let tok_len = tok_end - tok_start;
        if !(MIN_B64_TOKEN_BYTES..=MAX_B64_TOKEN_BYTES).contains(&tok_len) {
            continue;
        }
        // Skip runs already covered by an existing raw secret match (e.g. PEM body or JWT).
        if existing_spans
            .iter()
            .any(|&(s, e)| tok_start < e && s < tok_end)
        {
            continue;
        }

        let token = &text[tok_start..tok_end];
        let Some(decoded_str) = decode_base64_utf8_candidate(token) else {
            continue;
        };

        decoded_tokens += 1;
        total_decoded_bytes = total_decoded_bytes.saturating_add(decoded_str.len());

        let inner_hits = collect_raw_candidates(&decoded_str);
        if let Some(best) = inner_hits.into_iter().min_by_key(|c| c.priority) {
            candidates.push(RawCandidate {
                rule_id: best.rule_id,
                category: best.category,
                priority: best.priority,
                start: tok_start,
                end: tok_end,
            });
        }
    }
}

/// Sound necessary-condition byte guard for `DISCORD_BOT_TOKEN`:
/// Every valid token matches `[MN][A-Za-z0-9_-]{22,28}\.[A-Za-z0-9_-]{6}\.[A-Za-z0-9_-]{26,64}`,
/// so there MUST be two `.` bytes separated by exactly 6 base64url bytes with >=23 bytes before
/// the first dot and >=26 bytes after the second dot.
fn has_discord_token_shape(bytes: &[u8]) -> bool {
    if bytes.len() < 57 {
        return false;
    }
    let max_first_dot = bytes.len() - 34; // 1 + 6 + 1 + 26 = 34
    let mut i = 23usize;
    while i <= max_first_dot {
        if bytes[i] == b'.'
            && bytes[i + 7] == b'.'
            && bytes[i + 1..i + 7].iter().all(|&b| is_base64url_byte(b))
            && is_base64url_byte(bytes[i - 1])
            && is_base64url_byte(bytes[i + 8])
        {
            return true;
        }
        i += 1;
    }
    false
}

fn collect_raw_candidates(text: &str) -> Vec<RawCandidate> {
    let mut candidates: Vec<RawCandidate> = Vec::new();
    let rule_set = compiled_rule_set();

    // Single-pass literal prefilter triggers ONLY rules whose mandatory literal anchor appears.
    debug_assert!(rule_set.rules.len() <= 128);
    let mut matched_rules_mask = 0u128;
    for lit_idx in rule_set.prefilter.matches(text) {
        let rule_idx = rule_set.prefilter_to_rule[lit_idx];
        let bit = 1u128 << rule_idx;
        if (matched_rules_mask & bit) == 0 {
            matched_rules_mask |= bit;
            run_compiled_regex_rule(&rule_set.rules[rule_idx], text, &mut candidates);
        }
    }

    // Dedicated sound O(n) byte guard for `DISCORD_BOT_TOKEN`.
    if let Some(rule_idx) = rule_set.discord_bot_rule_idx {
        if has_discord_token_shape(text.as_bytes()) {
            run_compiled_regex_rule(&rule_set.rules[rule_idx], text, &mut candidates);
        }
    }

    let base_priority = REGEX_SPECS.len();

    for (start, end) in scan_bip39_phrases(text) {
        candidates.push(RawCandidate {
            rule_id: "BIP39_SEED_PHRASE",
            category: "crypto_auth_pii",
            priority: base_priority,
            start,
            end,
        });
    }

    for (start, end) in scan_credit_cards(text) {
        candidates.push(RawCandidate {
            rule_id: "CREDIT_CARD_LUHN",
            category: "crypto_auth_pii",
            priority: base_priority + 1,
            start,
            end,
        });
    }

    for (start, end) in scan_otp_6digit(text) {
        candidates.push(RawCandidate {
            rule_id: "OTP_6DIGIT",
            category: "crypto_auth_pii",
            priority: base_priority + 2,
            start,
            end,
        });
    }

    candidates
}

pub(crate) fn scan_secrets_impl(text: &str) -> Vec<SecretMatch> {
    if text.is_empty() {
        return Vec::new();
    }

    let mut candidates = collect_raw_candidates(text);

    // Defeat zero-width, Unicode Tag, BiDi, fullwidth, math alphanumeric, dash, and
    // Cyrillic/Greek homoglyph smuggling while mapping matched byte spans back onto exact
    // original UTF-8 boundaries.
    let has_confusables = has_stealth_or_confusable(text);
    if has_confusables {
        let view = build_normalized_view(text, false);
        if !view.text.is_empty() && view.text != text {
            for mut smuggled in collect_raw_candidates(&view.text) {
                if let Some((orig_start, orig_end)) = view.map_span(smuggled.start, smuggled.end) {
                    smuggled.start = orig_start;
                    smuggled.end = orig_end;
                    candidates.push(smuggled);
                }
            }
        }
    }

    // Defeat JSON-escaped (`\n`, `\r`, `\t`, `\/`, `\\\"`, `\uXXXX`), shell (`\<newline>`),
    // PowerShell (`` `<newline> ``), and URL percent-encoded (`%XX`) split/obfuscated bypasses,
    // also combining homoglyph/stealth folding if present.
    let raw_bytes = text.as_bytes();
    if raw_bytes.contains(&b'\\') || raw_bytes.contains(&b'`') || raw_bytes.contains(&b'%') {
        let view = build_normalized_view(text, true);
        if !view.text.is_empty() && view.text != text {
            for mut decoded in collect_raw_candidates(&view.text) {
                if let Some((orig_start, orig_end)) = view.map_span(decoded.start, decoded.end) {
                    decoded.start = orig_start;
                    decoded.end = orig_end;
                    candidates.push(decoded);
                }
            }
        }
    }

    // Bounded depth-1 Base64 candidate decode-and-rescan (Kubernetes Secret YAML / .env blobs).
    scan_base64_encoded_secrets(text, &mut candidates);

    // Filter strictly to valid UTF-8 non-empty ranges.
    candidates.retain(|c| {
        c.start < c.end
            && c.end <= text.len()
            && text.is_char_boundary(c.start)
            && text.is_char_boundary(c.end)
    });

    if candidates.is_empty() {
        return Vec::new();
    }

    // Sort by start ascending, then longer span first, then higher rule specificity first.
    candidates.sort_by_key(|c| (c.start, Reverse(c.end - c.start), c.priority));

    let mut merged: Vec<RawCandidate> = Vec::with_capacity(candidates.len());
    for cand in candidates {
        if let Some(prev) = merged.last_mut() {
            if cand.start < prev.end {
                if cand.end > prev.end {
                    prev.end = cand.end;
                }
                continue;
            }
        }
        merged.push(cand);
    }

    merged
        .into_iter()
        .map(|m| {
            let raw_slice = &text[m.start..m.end];
            let preview = build_masked_preview_for_rule(m.rule_id, raw_slice);
            SecretMatch {
                rule_id: m.rule_id.to_string(),
                category: m.category.to_string(),
                byte_range: (m.start, m.end),
                masked_preview: preview,
            }
        })
        .collect()
}
