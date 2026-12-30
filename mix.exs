defmodule ExAwsSnsVerifier.MixProject do
  use Mix.Project

  @version "0.2.5"
  @source_url "https://github.com/GustavoZiaugra/ex_aws_sns_verifier"

  def project do
    [
      app: :ex_aws_sns_verifier,
      version: @version,
      elixir: "~> 1.16",
      start_permanent: Mix.env() == :prod,
      elixirc_paths: elixirc_paths(Mix.env()),
      deps: deps(),
      description: description(),
      package: package(),
      source_url: @source_url,
      docs: docs(),
      dialyzer: dialyzer()
    ]
  end

  def cli do
    [preferred_envs: [dialyzer: :test, credo: :test]]
  end

  def application do
    [extra_applications: [:logger, :crypto, :public_key, :inets, :ssl]]
  end

  defp elixirc_paths(:test), do: ["lib", "test/support"]
  defp elixirc_paths(_), do: ["lib"]

  defp deps do
    [
      {:credo, "~> 1.7", only: [:dev, :test], runtime: false},
      {:dialyxir, "~> 1.4", only: [:dev, :test], runtime: false},
      {:ex_doc, "~> 0.34", only: :dev, runtime: false},
      {:jason, "~> 1.0"},
      # Floor >= 1.20.5 fixes CVE-2026-130409 and CVE-2026-135639 (parameter and
      # multipart header memory exhaustion).
      {:plug, ">= 1.20.5 and < 2.0.0"},
      # Floor >= 2.2.1 fixes CVE-2026-105963 (secret key base exposure in
      # stack trace arguments on wrong-typed Plug.Crypto arguments).
      # Encrypted sessions must use key_length: 32; see README
      # "Upgrading to plug_crypto 2.2.1".
      {:plug_crypto, ">= 2.2.1 and < 3.0.0", optional: true}
    ]
  end

  defp description do
    "Verify AWS SNS HTTPS message authenticity — RSA-SHA256 signature verification " <>
      "for Notification, SubscriptionConfirmation, and UnsubscribeConfirmation payloads. " <>
      "The Elixir equivalent of Ruby's Aws::SNS::MessageVerifier."
  end

  defp package do
    [
      name: :ex_aws_sns_verifier,
      licenses: ["MIT"],
      links: %{
        "GitHub" => @source_url,
        "Changelog" => "#{@source_url}/blob/main/CHANGELOG.md",
        "AWS SNS Verification Docs" =>
          "https://docs.aws.amazon.com/sns/latest/dg/sns-verify-signature-of-message.html"
      }
    ]
  end

  defp docs do
    [
      main: "ExAwsSnsVerifier",
      extras: ["README.md", "CHANGELOG.md"],
      groups_for_modules: [
        Core: [ExAwsSnsVerifier, ExAwsSnsVerifier.Canonical],
        Infrastructure: [ExAwsSnsVerifier.Cert, ExAwsSnsVerifier.Url],
        Integration: [ExAwsSnsVerifier.Plug]
      ],
      source_url: @source_url,
      source_ref: "v#{@version}"
    ]
  end

  defp dialyzer do
    [
      flags: [:error_handling, :underspecs, :unmatched_returns],
      plt_add_apps: [:mix, :ex_unit]
    ]
  end
end
