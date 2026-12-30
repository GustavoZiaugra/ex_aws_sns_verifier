defmodule ExAwsSnsVerifier.Url do
  @moduledoc """
  URL host validation helpers for AWS SNS signing cert and subscribe URLs.

  Hardens `SigningCertURL` and `SubscribeURL` parsing by:
  - Requiring HTTPS scheme
  - Validating host matches `sns.<region>.amazonaws.com(.cn)?` pattern
  - Rejecting URLs with userinfo (credentials in URL), a port or a fragment
  - Requiring cert URLs to be a single `.pem` file at the root of the host, with
    no query string and no percent-encoding, such as
    `https://sns.us-east-1.amazonaws.com/SimpleNotificationService-0123abcd.pem`
  """

  @doc """
  Validate and parse a SigningCertURL.

  Returns `{:ok, uri}` on success or `{:error, :invalid_cert_url}` on failure.
  An accepted URL has only one spelling, so it can be used as a cache key.
  """
  @spec validate_signing_cert_url(String.t(), [String.t()]) :: {:ok, URI.t()} | {:error, atom()}
  def validate_signing_cert_url(url, allowed_regions) do
    # The SNS API is served from the same host, so only a plain file name counts
    with {:ok, %URI{query: nil, path: path} = uri} <- do_validate(url, allowed_regions),
         true <- Regex.match?(~r/\A\/[A-Za-z0-9_-]+\.pem\z/, path) do
      {:ok, uri}
    else
      _ -> {:error, :invalid_cert_url}
    end
  end

  @doc """
  Validate and parse a SubscribeURL.

  Returns `{:ok, uri}` on success or `{:error, :invalid_subscribe_url}` on failure.
  """
  @spec validate_subscribe_url(String.t(), [String.t()]) :: {:ok, URI.t()} | {:error, atom()}
  def validate_subscribe_url(url, allowed_regions) do
    case do_validate(url, allowed_regions) do
      {:ok, uri} -> {:ok, uri}
      :error -> {:error, :invalid_subscribe_url}
    end
  end

  @doc """
  Build a hostname regex pattern from a list of allowed AWS regions.

  Matches `sns.<region>.amazonaws.com` and `sns.<region>.amazonaws.com.cn`.
  Regions are matched literally.
  """
  @spec hostname_regex([String.t()]) :: Regex.t()
  def hostname_regex([]), do: ~r/(?!)/

  def hostname_regex(allowed_regions) do
    ~r/\Asns\.(?:#{Enum.map_join(allowed_regions, "|", &Regex.escape/1)})\.amazonaws\.com(\.cn)?\z/
  end

  # The URL must be spelled exactly `https://<host>/...`. That leaves no room for
  # userinfo, a port or an unusual host spelling.
  defp do_validate(url, allowed_regions) do
    # URI.new/1 raises for some strings that are not ASCII
    with true <- Regex.match?(~r/\A[!-~]+\z/, url),
         {:ok, %URI{host: host, fragment: nil} = uri} when is_binary(host) <- URI.new(url),
         true <- Regex.match?(hostname_regex(allowed_regions), host),
         true <- String.starts_with?(url, "https://#{host}/") do
      {:ok, uri}
    else
      _ -> :error
    end
  end
end
