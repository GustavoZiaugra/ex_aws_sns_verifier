defmodule ExAwsSnsVerifier.TestHttpServer do
  @moduledoc false

  # Minimal HTTP/1.1 server on 127.0.0.1 so the default :httpc client is
  # exercised over a real socket. Every request gets the same raw response.

  @doc false
  def start(status_line, headers, body) do
    {:ok, listener} = :gen_tcp.listen(0, [:binary, active: false, ip: {127, 0, 0, 1}])
    {:ok, port} = :inet.port(listener)

    response = [
      "HTTP/1.1 #{status_line}\r\n",
      Enum.map(headers, fn {name, value} -> "#{name}: #{value}\r\n" end),
      "content-length: #{byte_size(body)}\r\nconnection: close\r\n\r\n",
      body
    ]

    {:ok, _pid} = Task.start_link(fn -> tcp_loop(listener, response) end)
    port
  end

  @doc false
  def start_tls(cert_der, key, body) do
    options = [
      :binary,
      active: false,
      ip: {127, 0, 0, 1},
      cert: cert_der,
      key: {:RSAPrivateKey, :public_key.der_encode(:RSAPrivateKey, key)}
    ]

    {:ok, listener} = :ssl.listen(0, options)
    {:ok, {_address, port}} = :ssl.sockname(listener)

    response = "HTTP/1.1 200 OK\r\ncontent-length: #{byte_size(body)}\r\n\r\n" <> body
    {:ok, _pid} = Task.start_link(fn -> tls_loop(listener, response) end)
    port
  end

  defp tcp_loop(listener, response) do
    {:ok, socket} = :gen_tcp.accept(listener)
    {:ok, _request} = :gen_tcp.recv(socket, 0, 5_000)
    :ok = :gen_tcp.send(socket, response)
    :ok = :gen_tcp.close(socket)
    tcp_loop(listener, response)
  end

  defp tls_loop(listener, response) do
    {:ok, transport} = :ssl.transport_accept(listener)

    # A client that rejects the certificate fails the handshake
    _ =
      with {:ok, socket} <- :ssl.handshake(transport, 5_000),
           {:ok, _request} <- :ssl.recv(socket, 0, 5_000) do
        :ssl.send(socket, response)
      end

    tls_loop(listener, response)
  end
end
