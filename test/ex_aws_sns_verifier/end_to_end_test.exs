defmodule ExAwsSnsVerifier.EndToEndTest do
  @moduledoc """
  Verifies messages the way production does: an X.509 signing certificate is
  downloaded, decoded and cached, with no pre-seeded public key.
  """
  use ExUnit.Case, async: true

  import Plug.Conn
  import Plug.Test

  alias ExAwsSnsVerifier.Canonical
  alias ExAwsSnsVerifier.TestSupport

  @topic_arn "arn:aws:sns:us-east-1:123456789012:MyTopic"

  defmodule StubHttp do
    @moduledoc false
    @behaviour ExAwsSnsVerifier.Cert.HttpClientBehaviour

    @impl true
    def get(url) do
      send(self(), {:http_get, url})
      Process.get(:http_response)
    end
  end

  defmodule NoCache do
    @moduledoc false
    def get(_url), do: :not_found
    def put(_url, _key), do: :ok
  end

  setup do
    %{cert: der, key: key} = root_cert({:rsa, 2048, 65_537})
    Process.put(:http_response, {:ok, cert_pem(der)})

    # A unique URL per test keeps the real :persistent_term cache isolated
    url = "https://sns.us-east-1.amazonaws.com/e2e-#{System.unique_integer([:positive])}.pem"

    %{key: key, url: url, opts: [allowed_topic_arns: [@topic_arn], http_client: StubHttp]}
  end

  describe "X.509 signing certificates" do
    test "verifies a Notification and downloads the certificate only once", ctx do
      {raw, _} = signed_notification(ctx)
      url = ctx.url

      assert {:ok, %{"Message" => "Hello from SNS!"}} = ExAwsSnsVerifier.verify(raw, ctx.opts)
      assert_received {:http_get, ^url}

      assert {:ok, _} = ExAwsSnsVerifier.verify(raw, ctx.opts)
      refute_received {:http_get, _}
    end

    test "verifies a Notification without a Subject", ctx do
      raw = ctx |> payload() |> Map.drop(["Subject", "SubscribeURL"]) |> sign(ctx.key)
      assert {:ok, _} = ExAwsSnsVerifier.verify(raw, ctx.opts)
    end

    for type <- ~w(SubscriptionConfirmation UnsubscribeConfirmation) do
      test "verifies a #{type}", ctx do
        raw =
          %{topic_arn: @topic_arn, signing_cert_url: ctx.url}
          |> TestSupport.build_subscribe_payload()
          |> Map.put("Type", unquote(type))
          |> sign(ctx.key)

        assert {:ok, %{"Type" => unquote(type)}} = ExAwsSnsVerifier.verify(raw, ctx.opts)
      end
    end

    test "rejects a message signed by another key", ctx do
      %{key: other_key} = root_cert({:rsa, 2048, 65_537})
      {raw, _} = signed_notification(%{ctx | key: other_key})
      assert {:error, :signature_invalid} = ExAwsSnsVerifier.verify(raw, ctx.opts)
    end

    test "rejects a message changed after signing", ctx do
      {_, signed} = signed_notification(ctx)

      for field <- ~w(Message MessageId Subject) do
        raw = signed |> Map.put(field, "tampered") |> Jason.encode!()
        assert {:error, :signature_invalid} = ExAwsSnsVerifier.verify(raw, ctx.opts)
      end
    end

    test "rejects certificates that are malformed or not RSA", ctx do
      {raw, _} = signed_notification(ctx)
      %{cert: ec_der} = root_cert({:namedCurve, :secp256r1})

      for body <- [cert_pem(ec_der), cert_pem("not der"), "", "<html></html>"] do
        Process.put(:http_response, {:ok, body})
        assert {:error, :invalid_cert_format} = ExAwsSnsVerifier.verify(raw, ctx.opts)
      end
    end

    test "rejects a truncated certificate", ctx do
      {raw, _} = signed_notification(ctx)
      {:ok, pem} = Process.get(:http_response)

      for body <- [binary_part(pem, 0, 200), "-----BEGIN CERTIFICATE-----", nil] do
        Process.put(:http_response, {:ok, body})
        assert {:error, :invalid_cert_format} = ExAwsSnsVerifier.verify(raw, ctx.opts)
        assert call_plug(raw, ctx.opts).status == 403
      end
    end

    test "rejects bodies that merely contain a certificate or a public key", ctx do
      {raw, _} = signed_notification(ctx)
      {:ok, pem} = Process.get(:http_response)

      public_key = {:RSAPublicKey, elem(ctx.key, 2), elem(ctx.key, 3)}
      key_entry = :public_key.pem_entry_encode(:RSAPublicKey, public_key)

      for body <- [
            "<Response><Value>\n#{pem}</Value></Response>",
            "#{pem}</Value></Response>",
            "text\n#{pem}",
            :public_key.pem_encode([key_entry]),
            :public_key.pem_encode([key_entry]) <> pem
          ] do
        Process.put(:http_response, {:ok, body})
        assert {:error, :invalid_cert_format} = ExAwsSnsVerifier.verify(raw, ctx.opts)
      end
    end

    test "accepts CRLF line endings, surrounding whitespace and a chain", ctx do
      {raw, _} = signed_notification(ctx)
      {:ok, pem} = Process.get(:http_response)
      %{cert: other_der} = root_cert({:rsa, 2048, 65_537})

      for body <- [
            String.replace(pem, "\n", "\r\n"),
            "\n" <> pem <> "\n\n",
            String.trim(pem),
            pem <> cert_pem(other_der)
          ] do
        Process.put(:http_response, {:ok, body})
        opts = Keyword.put(ctx.opts, :cert_cache, NoCache)
        assert {:ok, _} = ExAwsSnsVerifier.verify(raw, opts)
      end
    end
  end

  describe "a custom HTTP client that breaks its contract" do
    test "raises, so its return value is never taken for a result of verify/2", ctx do
      {raw, _} = signed_notification(ctx)
      {:ok, pem} = Process.get(:http_response)

      for response <- [pem, nil, :error, %{status: 200, body: pem}, {:ok, pem, []}] do
        Process.put(:http_response, response)

        for verify <- [&ExAwsSnsVerifier.verify/2, &ExAwsSnsVerifier.verify!/2, &call_plug/2] do
          assert_raise ArgumentError, ~r/StubHttp.get\/1 must return {:ok, body}/, fn ->
            verify.(raw, ctx.opts)
          end
        end
      end
    end
  end

  describe "SigningCertURL" do
    test "is not requested unless it is the plain URL of a certificate", ctx do
      for tail <- ["/?Action=ListTopics#.pem", "/?Action=ListTopics&x=.pem", ":8443/a.pem"] do
        url = "https://sns.us-east-1.amazonaws.com" <> tail
        {raw, _} = signed_notification(%{ctx | url: url})

        assert {:error, :invalid_cert_url} = ExAwsSnsVerifier.verify(raw, ctx.opts)

        conn = call_plug(raw, ctx.opts)
        assert conn.halted
        assert conn.status == 403
        refute_received {:http_get, _}
      end
    end

    test "allowed_regions also applies to a cached certificate", ctx do
      url = String.replace(ctx.url, "us-east-1", "eu-west-1")
      {raw, _} = signed_notification(%{ctx | url: url})
      us_only = Keyword.put(ctx.opts, :allowed_regions, ["us-east-1"])

      assert {:error, :invalid_cert_url} = ExAwsSnsVerifier.verify(raw, us_only)
      assert {:ok, _} = ExAwsSnsVerifier.verify(raw, ctx.opts)
      assert {:error, :invalid_cert_url} = ExAwsSnsVerifier.verify(raw, us_only)
    end
  end

  describe "certificate cache" do
    test "stores nothing until a signature has been verified", ctx do
      {raw, signed} = signed_notification(ctx)
      name = Path.basename(ctx.url)
      forged = Map.put(signed, "Signature", "AAAA")

      for url <- [ctx.url | Enum.map(1..20, &"#{ctx.url}##{&1}.pem")] do
        body = Jason.encode!(%{forged | "SigningCertURL" => url})
        assert {:error, _} = ExAwsSnsVerifier.verify(body, ctx.opts)
      end

      assert cached_urls(name) == []

      assert {:ok, _} = ExAwsSnsVerifier.verify(raw, ctx.opts)
      assert cached_urls(name) == [ctx.url]
    end

    test "one certificate has one entry however its URL is written", ctx do
      {_, signed} = signed_notification(ctx)
      %URI{host: host, path: path} = URI.parse(ctx.url)

      for url <- [
            ctx.url,
            "https://#{host}:443#{path}",
            "https://#{host}/#{path}",
            "https://#{host}/.#{path}",
            "https://#{host}#{path}?a.pem",
            "https://#{host}#{path}#a.pem",
            "https://#{host}#{String.replace(path, "/e", "/%65")}"
          ] do
        # SigningCertURL is not covered by the signature
        ExAwsSnsVerifier.verify(Jason.encode!(%{signed | "SigningCertURL" => url}), ctx.opts)
      end

      assert cached_urls(Path.basename(path)) == [ctx.url]
    end

    test "a cached key is not stored again", ctx do
      defmodule RecordingCache do
        @moduledoc false
        def get(url), do: Process.get({:cache, url}, :not_found)

        def put(url, key) do
          send(self(), {:cache_put, url})
          Process.put({:cache, url}, {:ok, key})
        end
      end

      {raw, _} = signed_notification(ctx)
      opts = Keyword.put(ctx.opts, :cert_cache, RecordingCache)
      url = ctx.url

      assert {:ok, _} = ExAwsSnsVerifier.verify(raw, opts)
      assert_received {:cache_put, ^url}
      assert {:ok, _} = ExAwsSnsVerifier.verify(raw, opts)
      refute_received {:cache_put, _}
    end
  end

  describe "SubscribeURL" do
    for type <- ~w(SubscriptionConfirmation UnsubscribeConfirmation) do
      test "of a #{type} must point at SNS", ctx do
        for url <- [
              "https://evil.example/x",
              "http://sns.us-east-1.amazonaws.com/confirm",
              "https://sns.us-east-1.amazonaws.com:8443/confirm"
            ] do
          raw =
            %{topic_arn: @topic_arn, signing_cert_url: ctx.url, subscribe_url: url}
            |> TestSupport.build_subscribe_payload()
            |> Map.put("Type", unquote(type))
            |> sign(ctx.key)

          assert {:error, :invalid_subscribe_url} = ExAwsSnsVerifier.verify(raw, ctx.opts)
          assert call_plug(raw, ctx.opts).status == 403
        end
      end
    end
  end

  describe "unauthenticated malformed input returns errors instead of raising" do
    test "wrong types in signed fields", ctx do
      {_, signed} = signed_notification(ctx)

      for {field, value, reason} <- [
            {"Timestamp", 123, :invalid_timestamp},
            {"Timestamp", "yesterday", :invalid_timestamp},
            {"Timestamp", nil, :missing_timestamp},
            {"SigningCertURL", 123, :invalid_cert_url},
            {"SigningCertURL", nil, :missing_signing_cert_url},
            {"Message", %{"a" => 1}, :invalid_field},
            {"Message", nil, :missing_field},
            {"Subject", %{"a" => 1}, :invalid_field},
            {"Signature", "%%%", :invalid_signature_encoding},
            {"Signature", nil, :missing_signature},
            {"SignatureVersion", nil, :missing_signature_version},
            {"SignatureVersion", "1", :unsupported_signature_version},
            {"SignatureVersion", "3", :unsupported_signature_version},
            {"SignatureVersion", 2, :unsupported_signature_version},
            {"TopicArn", ["x"], :topic_not_allowed}
          ] do
        raw = signed |> Map.put(field, value) |> Jason.encode!()

        assert {field, value, {:error, reason}} ==
                 {field, value, ExAwsSnsVerifier.verify(raw, ctx.opts)}
      end
    end

    test "missing fields and non-object bodies", ctx do
      {_, signed} = signed_notification(ctx)

      assert {:error, :missing_field} =
               signed
               |> Map.delete("MessageId")
               |> Jason.encode!()
               |> ExAwsSnsVerifier.verify(ctx.opts)

      assert {:error, :missing_topic_arn} =
               signed
               |> Map.delete("TopicArn")
               |> Jason.encode!()
               |> ExAwsSnsVerifier.verify(ctx.opts)

      for body <- ["[]", "1", "null", ""] do
        assert {:error, _} = ExAwsSnsVerifier.verify(body, ctx.opts)
      end
    end

    test "an empty topic allowlist rejects every message", ctx do
      {raw, _} = signed_notification(ctx)
      opts = Keyword.put(ctx.opts, :allowed_topic_arns, [])
      assert {:error, :no_allowed_topics} = ExAwsSnsVerifier.verify(raw, opts)
    end
  end

  describe "ExAwsSnsVerifier.Plug" do
    test "accepts a message verified against a downloaded certificate", ctx do
      {raw, _} = signed_notification(ctx)
      conn = call_plug(raw, ctx.opts)

      refute conn.halted
      assert {:ok, %{"Type" => "Notification"}} = conn.assigns.sns_verification
    end

    test "answers 403 when the certificate download fails", ctx do
      {raw, _} = signed_notification(ctx)

      for reason <- [
            {:cert_fetch_failed, 404},
            {:failed_connect, [{:to_address, {~c"10.0.0.1", 443}}]}
          ] do
        Process.put(:http_response, {:error, reason})
        conn = call_plug(raw, ctx.opts)

        assert conn.halted
        assert conn.status == 403
        assert conn.resp_body == "SNS verification failed: cert_fetch_failed"
        assert conn.assigns.sns_verification == {:error, reason}
      end
    end

    test "supports a custom body reader and handles its failure", ctx do
      {raw, _} = signed_notification(ctx)
      reader = fn result -> Keyword.put(ctx.opts, :body_reader, {__MODULE__, :read, [result]}) end

      assert {:ok, _} = call_plug("ignored", reader.({:ok, raw})).assigns.sns_verification

      conn = call_plug("ignored", reader.({:error, :timeout}))
      assert conn.status == 403
      assert conn.assigns.sns_verification == {:error, :body_read_failed}
    end
  end

  def read(conn, {:ok, body}), do: {:ok, body, conn}
  def read(_conn, {:error, reason}), do: {:error, reason}

  defp call_plug(raw, opts) do
    :post
    |> conn("/sns", raw)
    |> put_req_header("content-type", "text/plain; charset=UTF-8")
    |> ExAwsSnsVerifier.Plug.call(ExAwsSnsVerifier.Plug.init(opts))
  end

  defp payload(ctx) do
    TestSupport.build_notification_payload(%{topic_arn: @topic_arn, signing_cert_url: ctx.url})
  end

  defp signed_notification(ctx) do
    raw = ctx |> payload() |> sign(ctx.key)
    {raw, Jason.decode!(raw)}
  end

  defp sign(payload, key) do
    {:ok, canonical} = Canonical.build(payload)
    payload |> Map.put("Signature", TestSupport.sign_canonical(canonical, key)) |> Jason.encode!()
  end

  defp root_cert(key_spec) do
    :public_key.pkix_test_root_cert(~c"sns test", key: key_spec, digest: :sha256)
  end

  defp cached_urls(name) do
    for {{ExAwsSnsVerifier.Cert.Cache, url}, _} <- :persistent_term.get(),
        String.contains?(url, name),
        do: url
  end

  defp cert_pem(der), do: :public_key.pem_encode([{:Certificate, der, :not_encrypted}])
end
