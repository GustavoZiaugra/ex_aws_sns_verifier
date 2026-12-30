# ExAwsSnsVerifier

[![CI](https://github.com/GustavoZiaugra/ex_aws_sns_verifier/actions/workflows/ci.yml/badge.svg)](https://github.com/GustavoZiaugra/ex_aws_sns_verifier/actions/workflows/ci.yml)
[![Hex.pm](https://img.shields.io/hexpm/v/ex_aws_sns_verifier)](https://hex.pm/packages/ex_aws_sns_verifier)
[![Hex Docs](https://img.shields.io/badge/docs-hexpm-blue)](https://hexdocs.pm/ex_aws_sns_verifier)
[![Downloads](https://img.shields.io/hexpm/dt/ex_aws_sns_verifier)](https://hex.pm/packages/ex_aws_sns_verifier)
[![License](https://img.shields.io/hexpm/l/ex_aws_sns_verifier)](https://github.com/GustavoZiaugra/ex_aws_sns_verifier/blob/main/LICENSE)

**Verify AWS SNS HTTPS message authenticity — RSA-SHA256 signature verification for Elixir applications.**

ExAwsSnsVerifier validates `Notification`, `SubscriptionConfirmation`, and `UnsubscribeConfirmation` payloads sent via the AWS SNS HTTPS transport. It is the Elixir equivalent of Ruby's [`Aws::SNS::MessageVerifier`](https://docs.aws.amazon.com/sns/latest/dg/sns-verify-signature-of-message.html).

Depends only on Jason and Plug. Uses `:public_key` for RSA verification and `:httpc` for certificate fetching, so no HTTP client dependency is needed.

## Features

- 🔐 **RSA-SHA256 verification** — validates `SignatureVersion 2` signatures using the AWS signing certificate
- 📬 **All message types** — `Notification`, `SubscriptionConfirmation`, and `UnsubscribeConfirmation`
- 🛡️ **Topic ARN allowlist** — restrict which topics are accepted
- 🔒 **URL hardening** — enforces HTTPS, host whitelist (`sns.<region>.amazonaws.com`), no credentials or port in URL; cert URLs must be a plain `.pem` file, with no query string or fragment
- ⏰ **Replay protection** — configurable timestamp window (default: 1 hour)
- 🗄️ **Cert caching** — `:persistent_term`-backed cache with 24-hour TTL
- 🔌 **Pluggable HTTP client** — swap in Tesla, Req, Finch, or any custom client
- 🧩 **Plug integration** — `ExAwsSnsVerifier.Plug` for Phoenix / Plug pipelines
- ⚡ **Consistent error handling** — `verify/2` returns `{:ok, payload}` or `{:error, reason}`; `verify!/2` raises
- 📦 **Few runtime dependencies** — Jason and Plug; no HTTP client library needed
- 🧪 **Fully tested** — matrix across OTP 26–29 and Elixir 1.16–1.20

## Installation

Add `ex_aws_sns_verifier` to your `mix.exs`:

```elixir
def deps do
  [
    {:ex_aws_sns_verifier, "~> 0.2.6"}
  ]
end
```

Then run:

```bash
mix deps.get
```

## Upgrading to plug_crypto 2.2.1

This release requires `plug_crypto >= 2.2.1` to fix
[CVE-2026-105963](https://osv.dev/vulnerability/EEF-CVE-2026-105963).

If your application uses encrypted cookie sessions (`Plug.Session` with
`encryption_salt`), Plug.Crypto 2.x encrypts new cookies with
XChaCha20-Poly1305 and requires a 32-byte key:

- Set `key_length: 32` (or omit it; 32 is the default). Values of `16` or `24`
  now raise when an encrypted session is written.
- Old 1.x cookies written with a 32-byte key (the default) stay readable without
  further changes. If you used `key_length: 16` or `24`, list the old options
  under `rotating_options` to keep those cookies readable during the transition.
  Each entry must have its own `secret_key_base`: Plug does not fall back to
  `conn.secret_key_base` there, and without it every request with a cookie that
  the main options cannot read raises.

  Options given to `plug Plug.Session` are usually evaluated at compile time. To
  use the runtime secret, replace that line in your endpoint with a function plug:

  ```elixir
  plug :session

  defp session(conn, _opts) do
    opts =
      Plug.Session.init(
        store: :cookie,
        key: "_my_app_session",
        signing_salt: "...",
        encryption_salt: "...",
        key_length: 32,
        rotating_options: [
          [
            secret_key_base: conn.secret_key_base,
            key_length: 24,
            signing_salt: "...",
            encryption_salt: "..."
          ]
        ]
      )

    Plug.Session.call(conn, opts)
  end
  ```

  If you do not need the old sessions, leave `rotating_options` out: a cookie
  that cannot be read then starts a new, empty session.
- Do not run a mixed Plug.Crypto 1.x/2.x rollout: 1.x nodes cannot decrypt
  cookies written by 2.x. Upgrade all nodes together, or use a new cookie
  key/name for 2.x and let old sessions expire.

## Quick Start

### 1. One-shot verification

Pass the raw JSON body and a set of allowed topic ARNs:

```elixir
raw_body = ~s({
  "Type": "Notification",
  "MessageId": "22b80b92-fdea-4c2c-8f9d-bdfb0c7bf324",
  "TopicArn": "arn:aws:sns:us-east-1:123456789012:MyTopic",
  "Message": "Hello from SNS!",
  "Timestamp": "2026-05-13T12:00:00.000Z",
  "SignatureVersion": "2",
  "Signature": "...",
  "SigningCertURL": "https://sns.us-east-1.amazonaws.com/...pem",
  ...
})

opts = [
  allowed_topic_arns: ["arn:aws:sns:us-east-1:123456789012:MyTopic"]
]

{:ok, payload} = ExAwsSnsVerifier.verify(raw_body, opts)
```

### 2. With a Verifier struct (reusable config)

```elixir
verifier = ExAwsSnsVerifier.new(
  allowed_topic_arns: ["arn:aws:sns:us-east-1:123456789012:MyTopic"],
  timestamp_window_seconds: 300  # 5 minutes
)

{:ok, payload} = ExAwsSnsVerifier.verify(verifier, raw_body)
```

### 3. Raise on failure

```elixir
payload = ExAwsSnsVerifier.verify!(raw_body, opts)
# Raises ExAwsSnsVerifier.VerificationError on failure
```

### 4. With a Plug pipeline

```elixir
# In your router or endpoint
plug ExAwsSnsVerifier.Plug,
     allowed_topic_arns: ["arn:aws:sns:us-east-1:123456789012:MyTopic"]
```

The plug reads the raw body, verifies the SNS signature, and assigns `{:ok, payload}` or `{:error, reason}` to `conn.assigns.sns_verification`. On failure, the connection is halted with `403`.

## Configuration

### Verifier options

| Option | Default | Description |
|--------|---------|-------------|
| `allowed_topic_arns` | *(required)* | List of allowed TopicArn values |
| `allowed_regions` | All commercial regions | List of AWS regions for SigningCertURL and SubscribeURL validation |
| `timestamp_window_seconds` | `3600` | Replay protection window in seconds |
| `http_client` | `ExAwsSnsVerifier.Cert.HttpClient` | Module implementing `get/1` for cert fetching |
| `cert_cache` | `ExAwsSnsVerifier.Cert.Cache` | Module implementing `get/1` and `put/2` |

China (`cn-north-1`, `cn-northwest-1`) and GovCloud (`us-gov-east-1`,
`us-gov-west-1`) are not in the default `allowed_regions`. List them, or a region
newer than this release, explicitly.

### Custom HTTP client

Swap in your own HTTP client (Tesla, Req, Finch, etc.):

```elixir
defmodule MyApp.MyHttpClient do
  @behaviour ExAwsSnsVerifier.Cert.HttpClientBehaviour

  @impl true
  def get(url) do
    # Return {:ok, body} or {:error, reason}, and do not follow redirects:
    # only the original URL has been validated
    case Req.get(url, redirect: false, retry: false, decode_body: false) do
      {:ok, %{status: 200, body: body}} -> {:ok, body}
      {:ok, %{status: status}} -> {:error, {:cert_fetch_failed, status}}
      {:error, reason} -> {:error, reason}
    end
  end
end

verifier = ExAwsSnsVerifier.new(
  allowed_topic_arns: ["..."],
  http_client: MyApp.MyHttpClient
)
```

### Custom cert cache

A cache stores the public key of each certificate URL. `get/1` must return
`{:ok, public_key}` or `:not_found`; `put/2` is called after a message has been
verified with a newly downloaded key. For example, with ETS:

```elixir
defmodule MyApp.MyCache do
  use GenServer

  @behaviour ExAwsSnsVerifier.Cert.CacheBehaviour

  @ttl_seconds 3_600

  # Add MyApp.MyCache to your supervision tree
  def start_link(_opts), do: GenServer.start_link(__MODULE__, nil, name: __MODULE__)

  @impl GenServer
  def init(nil) do
    :ets.new(__MODULE__, [:named_table, :public, read_concurrency: true])
    {:ok, nil}
  end

  @impl ExAwsSnsVerifier.Cert.CacheBehaviour
  def get(url) do
    case :ets.lookup(__MODULE__, url) do
      [{^url, public_key, stored_at}] ->
        if now() - stored_at < @ttl_seconds, do: {:ok, public_key}, else: :not_found

      [] ->
        :not_found
    end
  end

  @impl ExAwsSnsVerifier.Cert.CacheBehaviour
  def put(url, public_key) do
    :ets.insert(__MODULE__, {url, public_key, now()})
  end

  defp now, do: System.monotonic_time(:second)
end
```

Then pass it with `cert_cache: MyApp.MyCache`.

## Error Reasons

`verify/2` returns `{:error, reason}` with one of the following reasons:

| Error | Meaning |
|-------|---------|
| `:invalid_json` | Body is not valid JSON |
| `:unknown_message_type` | `Type` is not Notification/SubscriptionConfirmation/UnsubscribeConfirmation |
| `:missing_signature_version` | No `SignatureVersion` field |
| `:unsupported_signature_version` | `SignatureVersion` is not `"2"` (SHA256), the only supported one |
| `:missing_timestamp` | No `Timestamp` field |
| `:invalid_timestamp` | Timestamp is not valid ISO 8601 |
| `:invalid_field` | Message field is not a string |
| `:timestamp_out_of_window` | Message is outside the replay window |
| `:missing_topic_arn` | No `TopicArn` field |
| `:no_allowed_topics` | Allowlist is empty |
| `:topic_not_allowed` | TopicArn not in allowlist |
| `:missing_signature` | No `Signature` field |
| `:invalid_signature_encoding` | Signature is not valid Base64 |
| `:invalid_subscribe_url` | SubscribeURL of a confirmation message does not point at SNS in an allowed region |
| `:invalid_cert_url` | SigningCertURL is not the URL of an SNS certificate file in an allowed region |
| `:missing_signing_cert_url` | No `SigningCertURL` field |
| `:invalid_cert_format` | Downloaded certificate is not a valid RSA certificate |
| `{:cert_fetch_failed, status}` | Certificate download returned a non-200 status; other HTTP client errors are returned as they are |
| `:missing_field` | A field required for the signature is missing |
| `:signature_invalid` | RSA-SHA256 signature does not verify |

## How it works

1. **Parse** — decodes the JSON body
2. **Validate type** — confirms one of the three supported message types
3. **Validate signature version** — only `SignatureVersion 2` (RSA-SHA256)
4. **Validate timestamp** — checks the message is within the replay window
5. **Validate topic** — confirms the `TopicArn` is in the allowlist
6. **Build canonical string** — constructs the signed payload per AWS spec
7. **Validate SubscribeURL** — for the two confirmation types, it must point at SNS
8. **Fetch cert** — validates `SigningCertURL` and takes its key from the cache or downloads it
9. **Verify signature** — RSA-SHA256 verification using `:public_key`; a newly downloaded key is cached only if this succeeds

The `x-amz-sns-message-type` request header is not signed and not checked. Use
the `"Type"` of the verified payload.

## Development

```bash
git clone https://github.com/GustavoZiaugra/ex_aws_sns_verifier.git
cd ex_aws_sns_verifier
mix deps.get
mix compile --warnings-as-errors

# Run tests
mix test

# Quality checks
mix format --check-formatted
mix credo --strict
mix dialyzer

# Generate docs
mix docs
```

## Links

- [AWS SNS Message Verification Docs](https://docs.aws.amazon.com/sns/latest/dg/sns-verify-signature-of-message.html)
- [Hex.pm](https://hex.pm/packages/ex_aws_sns_verifier)
- [HexDocs](https://hexdocs.pm/ex_aws_sns_verifier)

## License

MIT © [Gustavo Ziaugra](https://github.com/GustavoZiaugra)
