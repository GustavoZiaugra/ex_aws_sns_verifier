defmodule ExAwsSnsVerifier do
  @moduledoc """
  Verify the authenticity of AWS SNS HTTPS messages.

  This is the Elixir equivalent of Ruby's `Aws::SNS::MessageVerifier`, filling a
  gap in the Elixir ecosystem. It verifies RSA-SHA256 (SignatureVersion 2)
  signatures on `Notification`, `SubscriptionConfirmation`, and
  `UnsubscribeConfirmation` payloads.

  ## Usage

  ### One-shot verification

      raw_body = ~s({\"Type\": \"Notification\", ...})
      opts = [allowed_topic_arns: [\"arn:aws:sns:us-east-1:123456789012:MyTopic\"]]

      {:ok, payload} = ExAwsSnsVerifier.verify(raw_body, opts)
      # or
      payload = ExAwsSnsVerifier.verify!(raw_body, opts)

  ### With Verifier struct (reused config)

      verifier = ExAwsSnsVerifier.new(allowed_topic_arns: [\"...\"])
      {:ok, payload} = ExAwsSnsVerifier.verify(verifier, raw_body)

  ### Error reasons

  On failure, `verify/2` returns `{:error, reason}` where reason is one of:

      :invalid_cert_url           — SigningCertURL is not the URL of an SNS certificate file
      :invalid_subscribe_url      — SubscribeURL of a confirmation message does not point at SNS
      :topic_not_allowed          — TopicArn not in allowed list
      :unsupported_signature_version — Only SignatureVersion 2 (SHA256) supported
      :timestamp_out_of_window    — Message timestamp is outside the replay window
      :missing_field              — Required field is missing from message body
      :invalid_field              — Message field is not a string
      :signature_invalid          — RSA-SHA256 signature does not verify
      {:cert_fetch_failed, status} — HTTP error fetching signing cert

  The README lists every reason.

  `verify/2` only sees the message body. The `x-amz-sns-message-type` request
  header is not signed and not checked; use the `"Type"` of the returned payload.
  """

  alias ExAwsSnsVerifier.{Canonical, Cert, Url}

  defstruct [
    :allowed_topic_arns,
    :allowed_regions,
    :timestamp_window_seconds,
    :http_client,
    :cert_cache
  ]

  @type t :: %__MODULE__{
          allowed_topic_arns: [String.t()],
          allowed_regions: [String.t()],
          timestamp_window_seconds: pos_integer(),
          http_client: module(),
          cert_cache: module()
        }

  @typedoc """
  Reason returned when verification fails.

  Usually an atom. Failures while downloading the signing certificate return
  whatever the HTTP client reported, such as `{:cert_fetch_failed, 404}`.
  """
  @type error_reason :: atom() | {:cert_fetch_failed, pos_integer()} | term()

  # https://docs.aws.amazon.com/general/latest/gr/sns.html
  @default_regions ~w(
    us-east-1 us-east-2 us-west-1 us-west-2
    eu-west-1 eu-west-2 eu-west-3 eu-central-1 eu-central-2 eu-north-1 eu-south-1 eu-south-2
    ap-east-1 ap-east-2 ap-south-1 ap-south-2
    ap-southeast-1 ap-southeast-2 ap-southeast-3 ap-southeast-4 ap-southeast-5 ap-southeast-6
    ap-southeast-7 ap-northeast-1 ap-northeast-2 ap-northeast-3
    sa-east-1 sa-west-1 mx-central-1 ca-central-1 ca-west-1
    me-south-1 me-central-1 il-central-1 af-south-1
  )

  @default_timestamp_window 3_600

  @doc """
  Create a new `ExAwsSnsVerifier` struct with persistent configuration.

  ## Options

    * `:allowed_topic_arns` — list of allowed TopicArn values (required)
    * `:allowed_regions` — list of AWS regions for SigningCertURL and SubscribeURL
      validation (defaults to all commercial regions). China and GovCloud regions,
      and regions newer than this release, must be listed explicitly, for example
      `["cn-north-1"]`. Raises `ArgumentError` for anything but a list of region names
    * `:timestamp_window_seconds` — replay window in seconds (default: 3600)
    * `:http_client` — module implementing `get/1` for cert fetching
      (default: `ExAwsSnsVerifier.Cert.HttpClient`, which uses `:httpc`), see
      `ExAwsSnsVerifier.Cert.HttpClientBehaviour`
    * `:cert_cache` — module implementing `get/1` and `put/2` for cert caching
      (default: `ExAwsSnsVerifier.Cert.Cache` using `:persistent_term`), see
      `ExAwsSnsVerifier.Cert.CacheBehaviour`
  """
  @spec new(keyword()) :: t()
  def new(opts \\ []) do
    %__MODULE__{
      allowed_topic_arns: Keyword.fetch!(opts, :allowed_topic_arns),
      allowed_regions:
        opts |> Keyword.get(:allowed_regions, @default_regions) |> check_regions!(),
      timestamp_window_seconds:
        Keyword.get(opts, :timestamp_window_seconds, @default_timestamp_window),
      http_client: Keyword.get(opts, :http_client, Cert.HttpClient),
      cert_cache: Keyword.get(opts, :cert_cache, Cert.Cache)
    }
  end

  @doc """
  Verify the authenticity of a raw SNS message body.

  Returns `{:ok, decoded_payload}` on success or `{:error, reason}` on failure.
  """
  @spec verify(String.t() | t(), keyword() | String.t()) ::
          {:ok, map()} | {:error, error_reason()}
  def verify(verifier_or_body, opts_or_body \\ [])

  def verify(%__MODULE__{} = verifier, raw_body) when is_binary(raw_body) do
    do_verify(verifier, raw_body)
  end

  def verify(raw_body, opts) when is_binary(raw_body) do
    verifier = new(opts)
    do_verify(verifier, raw_body)
  end

  @doc """
  Same as `verify/2` but raises `ExAwsSnsVerifier.VerificationError` on failure.
  """
  @spec verify!(String.t() | t(), keyword() | String.t()) :: map()
  def verify!(verifier_or_body, opts_or_body \\ [])

  def verify!(%__MODULE__{} = verifier, raw_body) when is_binary(raw_body) do
    case do_verify(verifier, raw_body) do
      {:ok, payload} -> payload
      {:error, reason} -> raise ExAwsSnsVerifier.VerificationError, reason: reason
    end
  end

  def verify!(raw_body, opts) when is_binary(raw_body) do
    verify!(new(opts), raw_body)
  end

  # ── private ────────────────────────────────────────────────────────────────

  defp check_regions!(regions) do
    if is_list(regions) and Enum.all?(regions, &region_name?/1) do
      regions
    else
      raise ArgumentError,
            ":allowed_regions must be a list of AWS region names such as " <>
              "[\"us-east-1\"], got: #{inspect(regions)}"
    end
  end

  defp region_name?(region), do: is_binary(region) and region =~ ~r/\A[a-z0-9-]+\z/

  defp do_verify(verifier, raw_body) do
    with {:ok, payload} <- decode_json(raw_body),
         :ok <- validate_type(payload),
         :ok <- validate_signature_version(payload),
         :ok <- validate_timestamp(verifier, payload),
         :ok <- validate_topic_arn(verifier, payload),
         {:ok, canonical} <- Canonical.build(payload),
         :ok <- validate_subscribe_url(verifier, payload),
         {:ok, signature} <- decode_signature(payload),
         {:ok, public_key, source} <- Cert.lookup(verifier, payload) do
      if verify_rsa_sha256(canonical, signature, public_key) do
        :ok = Cert.store(verifier, payload, public_key, source)
        {:ok, payload}
      else
        {:error, :signature_invalid}
      end
    end
  end

  defp decode_json(raw_body) when is_binary(raw_body) do
    case Jason.decode(raw_body) do
      {:ok, payload} -> {:ok, payload}
      {:error, _} -> {:error, :invalid_json}
    end
  end

  defp validate_type(%{"Type" => type})
       when type in ~w(Notification SubscriptionConfirmation UnsubscribeConfirmation),
       do: :ok

  defp validate_type(_), do: {:error, :unknown_message_type}

  defp validate_signature_version(%{"SignatureVersion" => "2"}), do: :ok

  defp validate_signature_version(%{"SignatureVersion" => version}) when not is_nil(version),
    do: {:error, :unsupported_signature_version}

  defp validate_signature_version(_), do: {:error, :missing_signature_version}

  defp validate_timestamp(verifier, %{"Timestamp" => timestamp}) when is_binary(timestamp) do
    case DateTime.from_iso8601(timestamp) do
      {:ok, dt, _} ->
        now = DateTime.utc_now()
        diff = DateTime.diff(now, dt, :second)

        if abs(diff) <= verifier.timestamp_window_seconds,
          do: :ok,
          else: {:error, :timestamp_out_of_window}

      {:error, _} ->
        {:error, :invalid_timestamp}
    end
  end

  defp validate_timestamp(_verifier, %{"Timestamp" => timestamp}) when not is_nil(timestamp),
    do: {:error, :invalid_timestamp}

  defp validate_timestamp(_verifier, _), do: {:error, :missing_timestamp}

  defp validate_topic_arn(%{allowed_topic_arns: arns}, %{"TopicArn" => arn})
       when is_list(arns) and arns != [] do
    if arn in arns, do: :ok, else: {:error, :topic_not_allowed}
  end

  defp validate_topic_arn(%{allowed_topic_arns: []}, _), do: {:error, :no_allowed_topics}
  defp validate_topic_arn(_verifier, _), do: {:error, :missing_topic_arn}

  # Receivers visit this URL to confirm the subscription. Canonical.build/1 has
  # already checked that confirmation messages have it as a string.
  defp validate_subscribe_url(verifier, %{"Type" => type, "SubscribeURL" => url})
       when type in ~w(SubscriptionConfirmation UnsubscribeConfirmation) do
    with {:ok, _uri} <- Url.validate_subscribe_url(url, verifier.allowed_regions), do: :ok
  end

  defp validate_subscribe_url(_verifier, _notification), do: :ok

  defp decode_signature(%{"Signature" => sig}) when is_binary(sig) do
    case Base.decode64(sig) do
      {:ok, decoded} -> {:ok, decoded}
      :error -> {:error, :invalid_signature_encoding}
    end
  end

  defp decode_signature(_), do: {:error, :missing_signature}

  defp verify_rsa_sha256(canonical, signature, public_key) do
    :public_key.verify(canonical, :sha256, signature, public_key)
  end
end
