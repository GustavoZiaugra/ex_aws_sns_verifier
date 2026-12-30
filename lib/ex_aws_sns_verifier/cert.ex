defmodule ExAwsSnsVerifier.Cert do
  @moduledoc """
  Certificate fetching and caching for AWS SNS message verification.

  Downloads the signing certificate from the `SigningCertURL` and extracts the
  RSA public key. Once a message signature has been verified with the key, it is
  cached in `:persistent_term` with a 24-hour TTL.
  The cache and HTTP client are replaceable via options.
  """

  alias ExAwsSnsVerifier.Url

  @doc """
  Fetch and decode the public key from a message's SigningCertURL.

  Validates the URL first, so `:allowed_regions` applies to cached certificates
  too. Then returns the cached key, or downloads the PEM certificate and extracts
  its RSA public key.

  A downloaded key is not cached here. `ExAwsSnsVerifier.verify/2` caches it once
  a message signature has been verified with it.
  """
  @spec fetch(ExAwsSnsVerifier.t(), map()) ::
          {:ok, tuple()} | {:error, ExAwsSnsVerifier.error_reason()}
  def fetch(verifier, message) do
    with {:ok, public_key, _source} <- lookup(verifier, message), do: {:ok, public_key}
  end

  @doc false
  @spec lookup(ExAwsSnsVerifier.t(), map()) ::
          {:ok, tuple(), :cached | :downloaded} | {:error, ExAwsSnsVerifier.error_reason()}
  def lookup(%ExAwsSnsVerifier{} = verifier, %{"SigningCertURL" => url}) when is_binary(url) do
    with {:ok, _uri} <- Url.validate_signing_cert_url(url, verifier.allowed_regions) do
      case verifier.cert_cache.get(url) do
        {:ok, public_key} -> {:ok, public_key, :cached}
        :not_found -> download(verifier.http_client, url)
      end
    end
  end

  def lookup(_verifier, %{"SigningCertURL" => url}) when not is_nil(url) do
    {:error, :invalid_cert_url}
  end

  def lookup(_verifier, _message) do
    {:error, :missing_signing_cert_url}
  end

  # Call only after a signature has been verified with the key. Otherwise anyone
  # who can reach the endpoint decides what is stored.
  @doc false
  @spec store(ExAwsSnsVerifier.t(), map(), tuple(), :cached | :downloaded) :: :ok
  def store(_verifier, _message, _public_key, :cached), do: :ok

  def store(verifier, %{"SigningCertURL" => url}, public_key, :downloaded) do
    _ = verifier.cert_cache.put(url, public_key)
    :ok
  end

  defp download(http_client, url) do
    case http_client.get(url) do
      {:ok, body} ->
        with {:ok, public_key} <- decode_public_key(body), do: {:ok, public_key, :downloaded}

      {:error, _reason} = error ->
        error

      # Must not reach the caller of verify/2 as if it were a result
      _other ->
        raise ArgumentError,
              "#{inspect(http_client)}.get/1 must return {:ok, body} or {:error, reason}"
    end
  end

  # AWS serves the signing certificate as an X.509 PEM file. The body must be that
  # file and nothing else: a certificate quoted inside another response does not
  # count.
  defp decode_public_key(body) do
    with true <- is_binary(body) and certificate_file?(body),
         [{:Certificate, der, :not_encrypted} | _] <- :public_key.pem_decode(body) do
      rsa_key_from_certificate(der)
    else
      _ -> {:error, :invalid_cert_format}
    end
  rescue
    # public_key raises on malformed PEM and DER
    _ -> {:error, :invalid_cert_format}
  end

  defp certificate_file?(body) do
    Regex.match?(
      ~r/\A\s*(?:-----BEGIN CERTIFICATE-----\s[A-Za-z0-9+\/=\s]+-----END CERTIFICATE-----\s*)+\z/,
      body
    )
  end

  defp rsa_key_from_certificate(der) do
    # #OTPCertificate{tbsCertificate, signatureAlgorithm, signature}
    {:OTPCertificate, tbs, _algorithm, _signature} = :public_key.pkix_decode_cert(der, :otp)

    # The 7th field of #OTPTBSCertificate{} is subjectPublicKeyInfo
    case elem(tbs, 7) do
      {:OTPSubjectPublicKeyInfo, _, {:RSAPublicKey, _, _} = public_key} -> {:ok, public_key}
      _ -> {:error, :invalid_cert_format}
    end
  end

  defmodule HttpClient do
    @moduledoc """
    Default HTTP client using `:httpc`.

    Fetches a URL with HTTPS, no redirect following, and a 5-second timeout.
    """

    @behaviour ExAwsSnsVerifier.Cert.HttpClientBehaviour

    @impl true
    def get(url) do
      with :ok <- start_inets(),
           :ok <- start_ssl() do
        case :httpc.request(
               :get,
               {String.to_charlist(url), []},
               [{:timeout, 5000}, {:autoredirect, false}],
               [{:body_format, :binary}]
             ) do
          {:ok, {{_, 200, _}, _, body}} ->
            {:ok, body}

          {:ok, {{_, 200}, _, body}} ->
            {:ok, body}

          {:ok, {{_, status, _}, _, _}} ->
            {:error, {:cert_fetch_failed, status}}

          {:ok, {{_, status}, _, _}} ->
            {:error, {:cert_fetch_failed, status}}

          {:error, reason} ->
            {:error, reason}
        end
      end
    end

    defp start_inets do
      case :inets.start() do
        :ok -> :ok
        {:error, {:already_started, _}} -> :ok
        error -> error
      end
    end

    defp start_ssl do
      case :ssl.start() do
        :ok -> :ok
        {:error, {:already_started, _}} -> :ok
        error -> error
      end
    end
  end

  defmodule Cache do
    @moduledoc """
    `:persistent_term`-backed cache with 24-hour TTL.

    Keys are `{__MODULE__, cert_url}` tuples. Values are `{inserted_at, public_key}`
    tuples. Entries older than 24 hours are evicted on read.
    """

    @behaviour ExAwsSnsVerifier.Cert.CacheBehaviour

    @ttl_seconds 86_400

    @impl true
    def get(key) do
      case :persistent_term.get({__MODULE__, key}, :not_found) do
        {:ok, {inserted_at, value}} ->
          if :erlang.monotonic_time(:second) - inserted_at < @ttl_seconds do
            {:ok, value}
          else
            :persistent_term.erase({__MODULE__, key})
            :not_found
          end

        other ->
          other
      end
    end

    @impl true
    def put(key, value) do
      :persistent_term.put({__MODULE__, key}, {:ok, {:erlang.monotonic_time(:second), value}})
      :ok
    end
  end
end
