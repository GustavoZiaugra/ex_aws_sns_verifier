defmodule ExAwsSnsVerifier.Cert.HttpClientTest do
  use ExUnit.Case

  alias ExAwsSnsVerifier.Cert.HttpClient
  alias ExAwsSnsVerifier.TestHttpServer

  describe "get/1 against a real server" do
    test "returns the body as a binary on 200" do
      port = TestHttpServer.start("200 OK", [], "certificate body")
      assert {:ok, "certificate body"} = HttpClient.get("http://127.0.0.1:#{port}/cert.pem")
    end

    test "returns the status for non-200 responses" do
      for {line, status} <- [{"404 Not Found", 404}, {"500 Internal Server Error", 500}] do
        port = TestHttpServer.start(line, [], "")

        assert {:error, {:cert_fetch_failed, ^status}} =
                 HttpClient.get("http://127.0.0.1:#{port}/cert.pem")
      end
    end

    test "does not follow redirects" do
      target = TestHttpServer.start("200 OK", [], "attacker certificate")
      location = [{"location", "http://127.0.0.1:#{target}/cert.pem"}]
      port = TestHttpServer.start("302 Found", location, "")

      assert {:error, {:cert_fetch_failed, 302}} =
               HttpClient.get("http://127.0.0.1:#{port}/cert.pem")
    end

    @tag capture_log: true
    test "refuses an HTTPS server with an untrusted certificate" do
      %{cert: cert, key: key} =
        :public_key.pkix_test_root_cert(~c"untrusted", key: {:rsa, 2048, 65_537}, digest: :sha256)

      port = TestHttpServer.start_tls(cert, key, "certificate body")

      assert {:error, {:failed_connect, _}} = HttpClient.get("https://127.0.0.1:#{port}/cert.pem")
    end
  end

  describe "get/1" do
    test "returns error for connection refused" do
      # Port 1 is unlikely to have a listener, should fail immediately
      assert {:error, _reason} = HttpClient.get("http://127.0.0.1:1/test.pem")
    end

    test "returns error for invalid URL" do
      assert {:error, _reason} = HttpClient.get("not_a_valid_url")
    end

    test "handles already started inets/ssl gracefully on subsequent calls" do
      # First call starts inets/ssl
      result1 = HttpClient.get("http://127.0.0.1:1/test.pem")
      assert match?({:error, _}, result1)

      # Second call should handle :already_started gracefully
      result2 = HttpClient.get("http://127.0.0.1:1/test.pem")
      assert match?({:error, _}, result2)
    end
  end
end
