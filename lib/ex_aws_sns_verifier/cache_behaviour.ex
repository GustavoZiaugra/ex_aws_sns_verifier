defmodule ExAwsSnsVerifier.Cert.CacheBehaviour do
  @moduledoc """
  Behaviour for pluggable caches of signing certificate public keys.

  Implement this module to use a custom cache instead of the default
  `:persistent_term`-based one. The cache decides how long entries live; the
  default keeps them for 24 hours.
  """

  @doc """
  Look up the public key stored for a certificate URL.

  Must return `{:ok, public_key}`, or `:not_found` when there is no entry or it
  has expired. No other value, such as `nil`, is accepted.
  """
  @callback get(url :: String.t()) :: {:ok, public_key :: term()} | :not_found

  @doc """
  Store the public key of a certificate URL. The return value is ignored.

  Called after a message signature has been verified with a downloaded key.
  """
  @callback put(url :: String.t(), public_key :: term()) :: any()
end
