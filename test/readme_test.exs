defmodule ExAwsSnsVerifier.ReadmeTest do
  @moduledoc """
  Compiles and runs the README examples as they are printed.
  """
  use ExUnit.Case

  import Plug.Conn
  import Plug.Test

  alias ExAwsSnsVerifier.TestHttpServer
  alias ExAwsSnsVerifier.TestSupport

  @readme File.read!(Path.expand("../README.md", __DIR__))
  @external_resource Path.expand("../README.md", __DIR__)

  # Written by plug 1.15.3 and plug_crypto 1.2.5 with the salts printed in the
  # README, key_length: 24 and secret_key_base: String.duplicate("a", 64).
  @legacy_cookie "QTEyOEdDTQ.gNjAulCGp7WG9rkOGBxrkIw0aBlseuVpIcnALbmKFA856MjBpUaZSdBpa8c." <>
                   "Sx49_lVCmJhfOFam.agzHaeSQukpaUFg7i5eyb8g68gk." <>
                   "3-FuyiDPxaXYWTeEBYk8Xw"

  @tag capture_log: true
  test "the session example reads old cookies and ignores unreadable ones" do
    compile!("""
    defmodule ExAwsSnsVerifier.ReadmeTest.SessionPipeline do
      use Plug.Builder
      #{example("rotating_options")}
    end
    """)

    assert {%{"user_id" => 1}, _} = session(@legacy_cookie)
    assert {empty, new_cookie} = session("garbage")
    assert empty == %{}
    assert {%{"seen" => true}, _} = session(new_cookie)
  end

  test "the HTTP client example follows HttpClientBehaviour" do
    # Req is not a dependency; this stands in for the parts the example uses
    compile!("""
    defmodule Req do
      def get(url, opts) do
        send(self(), {:req_opts, opts})

        case ExAwsSnsVerifier.Cert.HttpClient.get(url) do
          {:ok, body} -> {:ok, %{status: 200, body: body}}
          {:error, {:cert_fetch_failed, status}} -> {:ok, %{status: status, body: ""}}
          {:error, _} -> {:error, %RuntimeError{message: "connection refused"}}
        end
      end
    end
    """)

    compile!(example("MyApp.MyHttpClient"))
    client = Module.concat(["MyApp.MyHttpClient"])

    port = TestHttpServer.start("200 OK", [], "certificate body")
    assert {:ok, "certificate body"} = client.get("http://127.0.0.1:#{port}/cert.pem")
    assert_received {:req_opts, opts}
    assert opts[:redirect] == false

    port = TestHttpServer.start("404 Not Found", [], "")

    assert {:error, {:cert_fetch_failed, 404}} =
             client.get("http://127.0.0.1:#{port}/cert.pem")

    assert {:error, _} = client.get("http://127.0.0.1:1/cert.pem")
  end

  test "the cache example compiles without warnings and caches the certificate" do
    compile!(example("MyApp.MyCache"))
    start_supervised!(MyApp.MyCache)

    defmodule Http do
      @moduledoc false
      def get(url) do
        send(self(), {:http_get, url})
        {:ok, Process.get(:pem)}
      end
    end

    %{cert: der, key: key} =
      :public_key.pkix_test_root_cert(~c"sns", key: {:rsa, 2048, 65_537}, digest: :sha256)

    Process.put(:pem, :public_key.pem_encode([{:Certificate, der, :not_encrypted}]))
    {raw, payload} = TestSupport.build_signed_notification(key)

    opts = [
      allowed_topic_arns: [payload["TopicArn"]],
      http_client: Http,
      cert_cache: MyApp.MyCache
    ]

    assert {:ok, _} = ExAwsSnsVerifier.verify(raw, opts)
    assert_received {:http_get, _}
    assert {:ok, _} = ExAwsSnsVerifier.verify(raw, opts)
    refute_received {:http_get, _}
  end

  defp session(cookie) do
    pipeline = Module.concat(__MODULE__, "SessionPipeline")

    conn =
      :get
      |> conn("/")
      |> Map.put(:secret_key_base, String.duplicate("a", 64))
      |> put_req_cookie("_my_app_session", cookie)
      |> pipeline.call([])
      |> fetch_session()

    session = get_session(conn)
    conn = conn |> put_session("seen", true) |> send_resp(200, "")
    {session, conn.resp_cookies["_my_app_session"].value}
  end

  defp example(marker) do
    [code] =
      ~r/^ *```elixir\n(.*?)^ *```$/ms
      |> Regex.scan(@readme, capture: :all_but_first)
      |> List.flatten()
      |> Enum.filter(&String.contains?(&1, marker))

    code
  end

  defp compile!(code) do
    {_, diagnostics} = Code.with_diagnostics(fn -> Code.eval_string(code) end)
    assert diagnostics == []
  end
end
