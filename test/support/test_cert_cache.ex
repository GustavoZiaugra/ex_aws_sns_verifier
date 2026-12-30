defmodule ExAwsSnsVerifier.TestCertCache do
  @moduledoc false
  @behaviour ExAwsSnsVerifier.Cert.CacheBehaviour

  @impl true
  def get(url), do: ExAwsSnsVerifier.TestKeyServer.get_public_key(url)

  @impl true
  def put(_url, _value), do: :ok
end
