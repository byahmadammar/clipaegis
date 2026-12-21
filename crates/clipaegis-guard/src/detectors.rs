use std::cmp::Reverse;
use std::sync::OnceLock;

use regex::Regex;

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
    JwtHeader,
    DbUriPassword,
}

struct CompiledRegexRule {
    id: &'static str,
    category: &'static str,
    priority: usize,
    regex: Regex,
    prefer_group_1: bool,
    validator: RuleValidator,
}

struct RegexRuleSpec {
    id: &'static str,
    category: &'static str,
    pattern: &'static str,
    prefer_group_1: bool,
    validator: RuleValidator,
}

const REGEX_SPECS: &[RegexRuleSpec] = &[
    // AI & LLM
    RegexRuleSpec {
        id: "OPENAI_PROJECT_KEY",
        category: "ai_llm",
        pattern: r"\bsk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{20,220}\b",
        prefer_group_1: false,
        validator: RuleValidator::Standard,
    },
    RegexRuleSpec {
        id: "OPENAI_API_KEY",
        category: "ai_llm",
        pattern: r"\bsk-[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20}\b|\bsk-[A-Za-z0-9]{32,64}\b",
        prefer_group_1: false,
        validator: RuleValidator::Standard,
    },
    RegexRuleSpec {
        id: "ANTHROPIC_API_KEY",
        category: "ai_llm",
        pattern: r"\bsk-ant-(?:api\d{2}-|admin\d{2}-)?[A-Za-z0-9_-]{20,180}\b",
        prefer_group_1: false,
        validator: RuleValidator::Standard,
    },
    RegexRuleSpec {
        id: "GOOGLE_GEMINI_API_KEY",
        category: "ai_llm",
        pattern: r"\bAIza[0-9A-Za-z_-]{30,48}\b",
        prefer_group_1: false,
        validator: RuleValidator::Standard,
    },
    RegexRuleSpec {
        id: "HUGGINGFACE_TOKEN",
        category: "ai_llm",
        pattern: r"\bhf_[A-Za-z0-9]{28,64}\b",
        prefer_group_1: false,
        validator: RuleValidator::Standard,
    },
    RegexRuleSpec {
        id: "OPENROUTER_API_KEY",
        category: "ai_llm",
        pattern: r"\bsk-or-v1-[A-Za-z0-9]{32,96}\b",
        prefer_group_1: false,
        validator: RuleValidator::Standard,
    },
    RegexRuleSpec {
        id: "GROQ_API_KEY",
        category: "ai_llm",
        pattern: r"\bgsk_[A-Za-z0-9]{28,80}\b",
        prefer_group_1: false,
        validator: RuleValidator::Standard,
    },
    RegexRuleSpec {
        id: "PERPLEXITY_API_KEY",
        category: "ai_llm",
        pattern: r"\bpplx-[A-Za-z0-9]{28,80}\b",
        prefer_group_1: false,
        validator: RuleValidator::Standard,
    },
    RegexRuleSpec {
        id: "REPLICATE_API_TOKEN",
        category: "ai_llm",
        pattern: r"\br8_[A-Za-z0-9]{28,64}\b",
        prefer_group_1: false,
        validator: RuleValidator::Standard,
    },
    RegexRuleSpec {
        id: "FIREWORKS_API_KEY",
        category: "ai_llm",
        pattern: r#"\bfw_[A-Za-z0-9]{24,64}\b|(?i)\bfireworks[_a-z0-9]*(?:api[_-]?)?(?:key|token)\b\s*[:=]\s*["']?([A-Za-z0-9_-]{24,80})["']?"#,
        prefer_group_1: true,
        validator: RuleValidator::Standard,
    },
    RegexRuleSpec {
        id: "TOGETHER_API_KEY",
        category: "ai_llm",
        pattern: r#"\btgp_v1_[A-Za-z0-9_-]{24,80}\b|(?i)\btogether[_a-z0-9]*(?:api[_-]?)?(?:key|token)\b\s*[:=]\s*["']?([A-Za-z0-9_-]{24,80})["']?"#,
        prefer_group_1: true,
        validator: RuleValidator::Standard,
    },
    RegexRuleSpec {
        id: "MISTRAL_API_KEY",
        category: "ai_llm",
        pattern: r#"(?i)\bmistral[_a-z0-9]*(?:api[_-]?)?(?:key|token)\b\s*[:=]\s*["']?([A-Za-z0-9_-]{24,80})["']?"#,
        prefer_group_1: true,
        validator: RuleValidator::Standard,
    },
    // Git & Package Registries
    RegexRuleSpec {
        id: "GITHUB_PAT_CLASSIC",
        category: "git_registry",
        pattern: r"\bghp_[A-Za-z0-9]{30,64}\b",
        prefer_group_1: false,
        validator: RuleValidator::Standard,
    },
    RegexRuleSpec {
        id: "GITHUB_PAT_FINE_GRAINED",
        category: "git_registry",
        pattern: r"\bgithub_pat_[A-Za-z0-9_]{30,120}\b",
        prefer_group_1: false,
        validator: RuleValidator::Standard,
    },
    RegexRuleSpec {
        id: "GITHUB_OAUTH_TOKEN",
        category: "git_registry",
        pattern: r"\bgho_[A-Za-z0-9]{30,64}\b",
        prefer_group_1: false,
        validator: RuleValidator::Standard,
    },
    RegexRuleSpec {
        id: "GITHUB_USER_TO_SERVER_TOKEN",
        category: "git_registry",
        pattern: r"\bghu_[A-Za-z0-9]{30,64}\b",
        prefer_group_1: false,
        validator: RuleValidator::Standard,
    },
    RegexRuleSpec {
        id: "GITHUB_APP_INSTALLATION_TOKEN",
        category: "git_registry",
        pattern: r"\bghs_[A-Za-z0-9]{30,64}\b",
        prefer_group_1: false,
        validator: RuleValidator::Standard,
    },
    RegexRuleSpec {
        id: "GITHUB_REFRESH_TOKEN",
        category: "git_registry",
        pattern: r"\bghr_[A-Za-z0-9]{30,96}\b",
        prefer_group_1: false,
        validator: RuleValidator::Standard,
    },
    RegexRuleSpec {
        id: "GITLAB_PAT",
        category: "git_registry",
        pattern: r"\bglpat-[A-Za-z0-9_.-]{20,64}\b",
        prefer_group_1: false,
        validator: RuleValidator::Standard,
    },
    RegexRuleSpec {
        id: "NPM_ACCESS_TOKEN",
        category: "git_registry",
        pattern: r"\bnpm_[A-Za-z0-9]{30,64}\b",
        prefer_group_1: false,
        validator: RuleValidator::Standard,
    },
    RegexRuleSpec {
        id: "PYPI_API_TOKEN",
        category: "git_registry",
        pattern: r"\bpypi-[A-Za-z0-9_-]{32,200}\b",
        prefer_group_1: false,
        validator: RuleValidator::Standard,
    },
    RegexRuleSpec {
        id: "CRATES_IO_TOKEN",
        category: "git_registry",
        pattern: r"\bcio[A-Za-z0-9]{30,48}\b",
        prefer_group_1: false,
        validator: RuleValidator::Standard,
    },
    RegexRuleSpec {
        id: "DOCKER_HUB_PAT",
        category: "git_registry",
        pattern: r"\bdckr_pat_[A-Za-z0-9_-]{24,64}\b",
        prefer_group_1: false,
        validator: RuleValidator::Standard,
    },
    RegexRuleSpec {
        id: "NUGET_API_KEY",
        category: "git_registry",
        pattern: r#"\boy2[a-z0-9]{43}\b|(?i)\bnuget[_a-z0-9]*(?:api[_-]?)?(?:key|token)\b\s*[:=]\s*["']?([A-Za-z0-9_-]{24,72})["']?"#,
        prefer_group_1: true,
        validator: RuleValidator::Standard,
    },
    // Cloud & Infrastructure
    RegexRuleSpec {
        id: "AWS_ACCESS_KEY_ID",
        category: "cloud_infra",
        pattern: r"\b(?:AKIA|ABIA|ACCA|AGPA|AIDA|AIPA|ANPA|ANVA|APKA|AROA|ASCA|AZCA)[0-9A-Z]{16}\b",
        prefer_group_1: false,
        validator: RuleValidator::Standard,
    },
    RegexRuleSpec {
        id: "AWS_TEMP_SESSION_KEY",
        category: "cloud_infra",
        pattern: r"\bASIA[0-9A-Z]{16}\b",
        prefer_group_1: false,
        validator: RuleValidator::Standard,
    },
    RegexRuleSpec {
        id: "AWS_SECRET_ACCESS_KEY",
        category: "cloud_infra",
        pattern: r#"(?i)\baws[_-]?(?:secret[_-]?(?:access[_-]?)?key|session[_-]?token)\b\s*[:=]\s*["']?([A-Za-z0-9/+=]{36,120})["']?"#,
        prefer_group_1: true,
        validator: RuleValidator::Standard,
    },
    RegexRuleSpec {
        id: "GCP_OAUTH_TOKEN",
        category: "cloud_infra",
        pattern: r"\bya29\.[0-9A-Za-z_-]{24,220}\b",
        prefer_group_1: false,
        validator: RuleValidator::Standard,
    },
    RegexRuleSpec {
        id: "GCP_SERVICE_ACCOUNT_KEY",
        category: "cloud_infra",
        pattern: r#""private_key"\s*:\s*"-----BEGIN [A-Z ]*PRIVATE KEY-----[^"]+""#,
        prefer_group_1: false,
        validator: RuleValidator::Standard,
    },
    RegexRuleSpec {
        id: "AZURE_SAS_TOKEN",
        category: "cloud_infra",
        pattern: r#"sv=20\d{2}-\d{2}-\d{2}&[^\s"'<>\\]{3,200}?sig=[A-Za-z0-9%+/=]{24,120}|sig=[A-Za-z0-9%+/=]{24,120}&[^\s"'<>\\]{3,200}?sv=20\d{2}-\d{2}-\d{2}"#,
        prefer_group_1: false,
        validator: RuleValidator::Standard,
    },
    RegexRuleSpec {
        id: "AZURE_CONNECTION_STRING",
        category: "cloud_infra",
        pattern: r"(?i)\b(?:AccountKey|SharedAccessKey)=([A-Za-z0-9+/]{32,100}={0,2})",
        prefer_group_1: true,
        validator: RuleValidator::Standard,
    },
    RegexRuleSpec {
        id: "CLOUDFLARE_API_TOKEN",
        category: "cloud_infra",
        pattern: r#"(?i)\b(?:cloudflare|cf)[_-]?(?:api[_-]?)?(?:token|key)\b\s*[:=]\s*["']?([A-Za-z0-9_-]{32,64})["']?"#,
        prefer_group_1: true,
        validator: RuleValidator::Standard,
    },
    RegexRuleSpec {
        id: "DIGITALOCEAN_PAT",
        category: "cloud_infra",
        pattern: r"\bdop_v1_[A-Za-z0-9]{32,72}\b",
        prefer_group_1: false,
        validator: RuleValidator::Standard,
    },
    RegexRuleSpec {
        id: "DIGITALOCEAN_OAUTH_TOKEN",
        category: "cloud_infra",
        pattern: r"\bdo[or]_v1_[A-Za-z0-9]{32,72}\b",
        prefer_group_1: false,
        validator: RuleValidator::Standard,
    },
    RegexRuleSpec {
        id: "SUPABASE_ACCESS_TOKEN",
        category: "cloud_infra",
        pattern: r"\bsbp_(?:v\d+_)?[A-Za-z0-9]{28,72}\b",
        prefer_group_1: false,
        validator: RuleValidator::Standard,
    },
    RegexRuleSpec {
        id: "HASHICORP_VAULT_TOKEN",
        category: "cloud_infra",
        pattern: r"\bhv[sb]\.[A-Za-z0-9_-]{24,180}\b",
        prefer_group_1: false,
        validator: RuleValidator::Standard,
    },
    RegexRuleSpec {
        id: "DATABRICKS_PAT",
        category: "cloud_infra",
        pattern: r"\bdapi[a-fA-F0-9]{28,40}(?:-\d)?\b",
        prefer_group_1: false,
        validator: RuleValidator::Standard,
    },
    RegexRuleSpec {
        id: "GRAFANA_SERVICE_ACCOUNT_TOKEN",
        category: "cloud_infra",
        pattern: r"\b(?:glsa_[A-Za-z0-9_]{28,80}|glc_[A-Za-z0-9+/=_-]{32,160})\b",
        prefer_group_1: false,
        validator: RuleValidator::Standard,
    },
    RegexRuleSpec {
        id: "VERCEL_NETLIFY_TOKEN",
        category: "cloud_infra",
        pattern: r#"\bnfp_[A-Za-z0-9]{28,64}\b|(?i)\b(?:vercel|netlify)[_a-z0-9]*(?:auth[_-]?|api[_-]?)?(?:token|key)\b\s*[:=]\s*["']?([A-Za-z0-9_-]{24,80})["']?"#,
        prefer_group_1: true,
        validator: RuleValidator::Standard,
    },
    // Payments & SaaS
    RegexRuleSpec {
        id: "STRIPE_LIVE_SECRET_KEY",
        category: "payments_saas",
        pattern: r"\bsk_live_[0-9a-zA-Z]{20,120}\b",
        prefer_group_1: false,
        validator: RuleValidator::Standard,
    },
    RegexRuleSpec {
        id: "STRIPE_RESTRICTED_KEY",
        category: "payments_saas",
        pattern: r"\brk_live_[0-9a-zA-Z]{20,120}\b",
        prefer_group_1: false,
        validator: RuleValidator::Standard,
    },
    RegexRuleSpec {
        id: "STRIPE_WEBHOOK_SECRET",
        category: "payments_saas",
        pattern: r"\bwhsec_[0-9a-zA-Z]{24,96}\b",
        prefer_group_1: false,
        validator: RuleValidator::Standard,
    },
    RegexRuleSpec {
        id: "SHOPIFY_ACCESS_TOKEN",
        category: "payments_saas",
        pattern: r"\bshp(?:at|ss|ca|pa)_[A-Za-z0-9]{24,56}\b",
        prefer_group_1: false,
        validator: RuleValidator::Standard,
    },
    RegexRuleSpec {
        id: "SLACK_BOT_TOKEN",
        category: "payments_saas",
        pattern: r"\bxoxb-[0-9A-Za-z-]{24,100}\b",
        prefer_group_1: false,
        validator: RuleValidator::Standard,
    },
    RegexRuleSpec {
        id: "SLACK_USER_TOKEN",
        category: "payments_saas",
        pattern: r"\bxoxp-[0-9A-Za-z-]{24,120}\b",
        prefer_group_1: false,
        validator: RuleValidator::Standard,
    },
    RegexRuleSpec {
        id: "SLACK_APP_TOKEN",
        category: "payments_saas",
        pattern: r"\bxapp-[0-9A-Za-z-]{24,120}\b",
        prefer_group_1: false,
        validator: RuleValidator::Standard,
    },
    RegexRuleSpec {
        id: "SLACK_WEBHOOK_URL",
        category: "payments_saas",
        pattern: r"https://hooks\.slack\.com/services/T[A-Za-z0-9_]{6,16}/B[A-Za-z0-9_]{6,16}/[A-Za-z0-9_]{16,48}",
        prefer_group_1: false,
        validator: RuleValidator::Standard,
    },
    RegexRuleSpec {
        id: "DISCORD_BOT_TOKEN",
        category: "payments_saas",
        pattern: r"\b[MN][A-Za-z0-9_-]{22,28}\.[A-Za-z0-9_-]{6}\.[A-Za-z0-9_-]{26,44}\b",
        prefer_group_1: false,
        validator: RuleValidator::Standard,
    },
    RegexRuleSpec {
        id: "DISCORD_WEBHOOK_URL",
        category: "payments_saas",
        pattern: r"https://(?:ptb\.|canary\.)?discord(?:app)?\.com/api/webhooks/\d{14,22}/[A-Za-z0-9_-]{40,100}",
        prefer_group_1: false,
        validator: RuleValidator::Standard,
    },
    RegexRuleSpec {
        id: "TELEGRAM_BOT_TOKEN",
        category: "payments_saas",
        pattern: r"\b\d{8,12}:AA[A-Za-z0-9_-]{30,42}\b",
        prefer_group_1: false,
        validator: RuleValidator::Standard,
    },
    RegexRuleSpec {
        id: "SENDGRID_API_KEY",
        category: "payments_saas",
        pattern: r"\bSG\.[A-Za-z0-9_-]{16,36}\.[A-Za-z0-9_-]{28,72}\b",
        prefer_group_1: false,
        validator: RuleValidator::Standard,
    },
    RegexRuleSpec {
        id: "TWILIO_API_KEY",
        category: "payments_saas",
        pattern: r"\bSK[0-9a-fA-F]{32}\b",
        prefer_group_1: false,
        validator: RuleValidator::Standard,
    },
    RegexRuleSpec {
        id: "MAILGUN_API_KEY",
        category: "payments_saas",
        pattern: r"\bkey-[0-9a-fA-F]{32}\b",
        prefer_group_1: false,
        validator: RuleValidator::Standard,
    },
    RegexRuleSpec {
        id: "POSTMAN_API_KEY",
        category: "payments_saas",
        pattern: r"\bPMAK-[a-fA-F0-9]{24}-[a-fA-F0-9]{34}\b|\bPMAK-[a-fA-F0-9-]{36,72}\b",
        prefer_group_1: false,
        validator: RuleValidator::Standard,
    },
    RegexRuleSpec {
        id: "LINEAR_API_KEY",
        category: "payments_saas",
        pattern: r"\blin_api_[A-Za-z0-9]{30,60}\b",
        prefer_group_1: false,
        validator: RuleValidator::Standard,
    },
    RegexRuleSpec {
        id: "NOTION_API_TOKEN",
        category: "payments_saas",
        pattern: r"\b(?:ntn_[A-Za-z0-9]{32,64}|secret_[A-Za-z0-9]{38,52})\b",
        prefer_group_1: false,
        validator: RuleValidator::Standard,
    },
    // Crypto, Auth & PII
    RegexRuleSpec {
        id: "JWT_TOKEN",
        category: "crypto_auth_pii",
        pattern: r"\beyJ[A-Za-z0-9_-]{6,240}\.[A-Za-z0-9_-]{6,240}[A-Za-z0-9_-]*\.[A-Za-z0-9_-]{8,240}[A-Za-z0-9_-]*\b",
        prefer_group_1: false,
        validator: RuleValidator::JwtHeader,
    },
    RegexRuleSpec {
        id: "PEM_PRIVATE_KEY",
        category: "crypto_auth_pii",
        pattern: r"(?s)-----BEGIN (?:RSA |EC |DSA |ENCRYPTED |PGP )?PRIVATE KEY-----(?:.*?-----END (?:RSA |EC |DSA |ENCRYPTED |PGP )?PRIVATE KEY-----|[A-Za-z0-9+/=\r\n\t :-]{16,})",
        prefer_group_1: false,
        validator: RuleValidator::Standard,
    },
    RegexRuleSpec {
        id: "SSH_PUTTY_PRIVATE_KEY",
        category: "crypto_auth_pii",
        pattern: r"(?s)-----BEGIN OPENSSH PRIVATE KEY-----(?:.*?-----END OPENSSH PRIVATE KEY-----|[A-Za-z0-9+/=\r\n\t :-]{16,})|PuTTY-User-Key-File-[23]:\s*[A-Za-z0-9-]+(?:\r?\n[^\r\n]+){1,24}",
        prefer_group_1: false,
        validator: RuleValidator::Standard,
    },
    RegexRuleSpec {
        id: "DB_URI_CREDENTIALS",
        category: "crypto_auth_pii",
        pattern: r#"\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqp|amqps|mssql|sqlserver)://([^/\s:@"'<>\\]*):([^@\s"'<>\\]+)@([^\s"'<>\\]+)"#,
        prefer_group_1: false,
        validator: RuleValidator::DbUriPassword,
    },
    RegexRuleSpec {
        id: "URL_BASIC_AUTH_CREDENTIALS",
        category: "crypto_auth_pii",
        pattern: r#"\b(?:https?|ftps?|sftp|ssh|smtps?|ldaps?|git)://([^/\s:@"'<>\\]+):([^/@\s"'<>\\]+)@[^\s"'<>\\]+"#,
        prefer_group_1: false,
        validator: RuleValidator::DbUriPassword,
    },
    // Keep generic Authorization header lower priority than specific key prefixes.
    RegexRuleSpec {
        id: "AUTH_BEARER_BASIC_HEADER",
        category: "crypto_auth_pii",
        pattern: r"(?i)\bAuthorization\s*:\s*(?:Bearer|Basic|Token|ApiKey)\s+([A-Za-z0-9._~+/-]{16,}=*)",
        prefer_group_1: true,
        validator: RuleValidator::Standard,
    },
];

fn compiled_regex_rules() -> &'static [CompiledRegexRule] {
    static RULES: OnceLock<Vec<CompiledRegexRule>> = OnceLock::new();
    RULES.get_or_init(|| {
        REGEX_SPECS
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
            .collect()
    })
}

fn is_placeholder_secret(val: &str) -> bool {
    let trimmed = val.trim().trim_matches(|c| c == '"' || c == '\'');
    if trimmed.is_empty() || trimmed.starts_with("${") || trimmed.starts_with('<') {
        return true;
    }
    let upper = trimmed.to_ascii_uppercase();
    upper.contains("REDACTED")
        || upper.contains("EXAMPLE")
        || upper.contains("PLACEHOLDER")
        || upper.contains("CHANGEME")
        || upper.contains("REPLACE_ME")
        || upper.contains("YOUR_API_KEY")
        || upper.contains("YOUR-API-KEY")
        || upper.contains("YOUR_TOKEN")
        || upper.contains("YOUR-TOKEN")
        || upper.contains("YOUR_SECRET")
        || upper.contains("INSERT_KEY")
}

fn is_valid_db_password(pw: &str) -> bool {
    let trimmed = pw.trim();
    if trimmed.is_empty()
        || trimmed.starts_with("${")
        || trimmed.starts_with('$')
        || trimmed.starts_with('<')
        || trimmed.starts_with('{')
        || is_placeholder_secret(trimmed)
    {
        return false;
    }
    let lower = trimmed.to_ascii_lowercase();
    !matches!(
        lower.as_str(),
        "password"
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
            | "your_password"
            | "your-password"
    )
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
    let mut parts = token.split('.');
    let Some(header_b64) = parts.next() else {
        return false;
    };
    let Some(payload_b64) = parts.next() else {
        return false;
    };
    let Some(sig_b64) = parts.next() else {
        return false;
    };
    if parts.next().is_some() || payload_b64.len() < 4 || sig_b64.len() < 6 {
        return false;
    }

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
    has_alg || has_typ || has_enc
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

fn is_card_neighbor_char(ch: char) -> bool {
    ch.is_ascii_alphanumeric() || matches!(ch, '_' | '/' | '.')
}

fn scan_credit_cards(text: &str) -> Vec<(usize, usize)> {
    let mut results = Vec::new();
    let bytes = text.as_bytes();
    let n = bytes.len();
    let mut i = 0usize;

    while i < n {
        if !bytes[i].is_ascii_digit() {
            i += 1;
            continue;
        }

        // Reject if immediately preceded by identifier/path/UUID characters.
        if let Some(prev_ch) = text[..i].chars().next_back() {
            if is_card_neighbor_char(prev_ch) {
                while i < n && bytes[i].is_ascii_digit() {
                    i += 1;
                }
                continue;
            }
            if prev_ch == '-' {
                let before_dash = i - 1;
                if text[..before_dash]
                    .chars()
                    .next_back()
                    .is_some_and(|c| c.is_ascii_alphanumeric())
                {
                    while i < n && bytes[i].is_ascii_digit() {
                        i += 1;
                    }
                    continue;
                }
            }
        }

        let start = i;
        let mut digits: Vec<u8> = Vec::with_capacity(20);
        let mut group_lengths: Vec<usize> = Vec::new();
        let mut cur_group_len = 0usize;
        let mut separator: Option<u8> = None;
        let mut valid_format = true;
        let mut last_digit_end = i;

        while i < n {
            let b = bytes[i];
            if b.is_ascii_digit() {
                digits.push(b - b'0');
                cur_group_len += 1;
                i += 1;
                last_digit_end = i;
            } else if (b == b' ' || b == b'-') && i + 1 < n && bytes[i + 1].is_ascii_digit() {
                if let Some(sep) = separator {
                    if sep != b {
                        break;
                    }
                } else {
                    separator = Some(b);
                }
                group_lengths.push(cur_group_len);
                cur_group_len = 0;
                i += 1;
            } else {
                break;
            }
        }
        if cur_group_len > 0 {
            group_lengths.push(cur_group_len);
        }

        // Reject if immediately followed by identifier/float/UUID continuation.
        if let Some(next_ch) = text[last_digit_end..].chars().next() {
            if is_card_neighbor_char(next_ch)
                || (next_ch == '-'
                    && text[last_digit_end + 1..]
                        .chars()
                        .next()
                        .is_some_and(|c| c.is_ascii_alphanumeric()))
            {
                valid_format = false;
            }
        }

        if separator.is_some() && group_lengths.iter().any(|&glen| !(3..=6).contains(&glen)) {
            valid_format = false;
        }

        if valid_format && has_valid_card_iin_and_length(&digits) && passes_luhn(&digits) {
            results.push((start, last_digit_end));
        }

        i = last_digit_end.max(start + 1);
    }

    results
}

fn scan_otp_6digit(text: &str) -> Vec<(usize, usize)> {
    static STANDALONE_RE: OnceLock<Regex> = OnceLock::new();
    static EN_CTX_RE: OnceLock<Regex> = OnceLock::new();
    static AR_CTX_RE: OnceLock<Regex> = OnceLock::new();

    let standalone = STANDALONE_RE
        .get_or_init(|| Regex::new(r"^\d{3}(?:[\s-]\d{3}|\d{3})$").expect("valid standalone OTP"));
    let en_ctx = EN_CTX_RE.get_or_init(|| {
        Regex::new(
            r"(?i)\b((?:otp|2fa|totp|mfa|passcode)(?:\s+code)?|(?:verification|security|auth(?:entication)?|login|sign[-\s]?in|confirm(?:ation)?|one[-\s]?time|recovery|your)\s+code|code)\s*(?:is\s*[:=]?\s*|[:=]\s*|\s+)(\d{3}(?:[\s-]\d{3}|\d{3}))\b",
        )
        .expect("valid EN OTP regex")
    });
    let ar_ctx = AR_CTX_RE.get_or_init(|| {
        Regex::new(
            r"(?:رمز\s*(?:التحقق|التفعيل|الأمان|الامان|الدخول|المرور\s*المؤقت)|كود\s*(?:التحقق|التفعيل|الأمان|الامان))[\s:：=-]*(?:هو\s*)?(\d{3}(?:[\s-]\d{3}|\d{3}))\b",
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

        // Guard bare `code` against benign programming contexts (`error code`, `status code`, etc.).
        if kw.as_str().eq_ignore_ascii_case("code") {
            let prefix_window_start = kw.start().saturating_sub(24);
            let mut safe_start = prefix_window_start;
            while !text.is_char_boundary(safe_start) && safe_start < kw.start() {
                safe_start += 1;
            }
            let preceding = text[safe_start..kw.start()].trim_end().to_ascii_lowercase();
            let benign_prefix = [
                "error", "status", "exit", "return", "zip", "postal", "country", "area", "color",
                "colour", "http", "hash", "byte", "char", "op", "source",
            ]
            .iter()
            .any(|w| preceding.ends_with(w));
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

pub(crate) fn build_masked_preview(raw: &str) -> String {
    let chars: Vec<char> = raw.chars().take(12).collect();
    let total_chars = raw.chars().count();
    if total_chars <= 8 {
        return "******".to_string();
    }
    if total_chars <= 16 {
        let head: String = chars.iter().take(3).collect();
        return format!("{head}***");
    }

    // Show recognizable vendor prefix up to `-` or `_` (capped at 8 chars) + `***`.
    let mut prefix_len = 5usize;
    for (idx, &ch) in chars.iter().take(9).enumerate() {
        if ch == '-' || ch == '_' || ch == '.' {
            prefix_len = idx + 1;
        }
    }
    let head: String = chars.iter().take(prefix_len.min(8)).collect();
    format!("{head}***")
}

#[derive(Clone)]
struct RawCandidate {
    rule_id: &'static str,
    category: &'static str,
    priority: usize,
    start: usize,
    end: usize,
}

fn is_stealth_smuggling_char(ch: char) -> bool {
    matches!(
        ch,
        '\u{200B}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2060}'
            | '\u{2066}'..='\u{2069}'
            | '\u{FEFF}'
    )
}

fn collect_raw_candidates(text: &str) -> Vec<RawCandidate> {
    let mut candidates: Vec<RawCandidate> = Vec::new();

    for rule in compiled_regex_rules() {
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
                if is_placeholder_secret(chosen.as_str()) {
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
                let slice = mat.as_str();
                if is_placeholder_secret(slice) {
                    continue;
                }
                if rule.validator == RuleValidator::JwtHeader && !is_valid_jwt(slice) {
                    continue;
                }
                candidates.push(RawCandidate {
                    rule_id: rule.id,
                    category: rule.category,
                    priority: rule.priority,
                    start: mat.start(),
                    end: mat.end(),
                });
            }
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

    // Defeat zero-width and Trojan-Source BiDi secret smuggling inside tokens
    // while mapping matched byte spans back onto exact original UTF-8 boundaries
    // using a sparse gap table (O(removed gaps) memory instead of O(text.len())).
    if text.chars().any(is_stealth_smuggling_char) {
        let mut stripped = String::with_capacity(text.len());
        let mut gaps: Vec<(usize, usize)> = Vec::new();
        let mut removed_bytes = 0usize;

        for ch in text.chars() {
            if is_stealth_smuggling_char(ch) {
                removed_bytes += ch.len_utf8();
                let s_pos = stripped.len();
                if let Some(last) = gaps.last_mut() {
                    if last.0 == s_pos {
                        last.1 = removed_bytes;
                        continue;
                    }
                }
                gaps.push((s_pos, removed_bytes));
                continue;
            }
            stripped.push(ch);
        }

        if !stripped.is_empty() && !gaps.is_empty() {
            let removed_before_or_at = |pos: usize| -> usize {
                let idx = gaps.partition_point(|&(g_pos, _)| g_pos <= pos);
                if idx == 0 {
                    0
                } else {
                    gaps[idx - 1].1
                }
            };
            let removed_strictly_before = |pos: usize| -> usize {
                let idx = gaps.partition_point(|&(g_pos, _)| g_pos < pos);
                if idx == 0 {
                    0
                } else {
                    gaps[idx - 1].1
                }
            };

            for mut smuggled in collect_raw_candidates(&stripped) {
                if smuggled.start < smuggled.end && smuggled.end <= stripped.len() {
                    smuggled.start += removed_before_or_at(smuggled.start);
                    smuggled.end += removed_strictly_before(smuggled.end);
                    candidates.push(smuggled);
                }
            }
        }
    }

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
            let preview =
                if m.rule_id == "DB_URI_CREDENTIALS" || m.rule_id == "URL_BASIC_AUTH_CREDENTIALS" {
                    let scheme_end = raw_slice.find("://").map_or(0, |i| i + 3);
                    let head: String = raw_slice.chars().take(scheme_end.max(4)).collect();
                    format!("{head}***")
                } else {
                    build_masked_preview(raw_slice)
                };
            SecretMatch {
                rule_id: m.rule_id.to_string(),
                category: m.category.to_string(),
                byte_range: (m.start, m.end),
                masked_preview: preview,
            }
        })
        .collect()
}
