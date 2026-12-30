defmodule ExAwsSnsVerifier.UrlTest do
  use ExUnit.Case, async: true

  alias ExAwsSnsVerifier.Url

  @allowed_regions ["us-east-1", "eu-west-1"]

  describe "validate_signing_cert_url/2" do
    test "accepts valid HTTPS SNS cert URL with .pem extension" do
      url = "https://sns.us-east-1.amazonaws.com/test.pem"

      assert {:ok, %URI{scheme: "https", host: "sns.us-east-1.amazonaws.com"}} =
               Url.validate_signing_cert_url(url, @allowed_regions)
    end

    test "accepts AWS China endpoint" do
      url = "https://sns.us-east-1.amazonaws.com.cn/test.pem"

      assert {:ok, %URI{host: "sns.us-east-1.amazonaws.com.cn"}} =
               Url.validate_signing_cert_url(url, @allowed_regions)
    end

    test "rejects HTTP scheme" do
      url = "http://sns.us-east-1.amazonaws.com/test.pem"
      assert {:error, :invalid_cert_url} = Url.validate_signing_cert_url(url, @allowed_regions)
    end

    test "rejects invalid host" do
      url = "https://evil.example.com/test.pem"
      assert {:error, :invalid_cert_url} = Url.validate_signing_cert_url(url, @allowed_regions)
    end

    test "rejects host with wrong region" do
      url = "https://sns.ap-south-1.amazonaws.com/test.pem"
      assert {:error, :invalid_cert_url} = Url.validate_signing_cert_url(url, @allowed_regions)
    end

    test "rejects URL without .pem extension" do
      url = "https://sns.us-east-1.amazonaws.com/test.crt"
      assert {:error, :invalid_cert_url} = Url.validate_signing_cert_url(url, @allowed_regions)
    end

    test "rejects URL with userinfo (credentials)" do
      url = "https://user:pass@sns.us-east-1.amazonaws.com/test.pem"
      assert {:error, :invalid_cert_url} = Url.validate_signing_cert_url(url, @allowed_regions)
    end

    test "rejects URL with missing host" do
      url = "https:///test.pem"
      assert {:error, :invalid_cert_url} = Url.validate_signing_cert_url(url, @allowed_regions)
    end

    test "rejects non-URL strings" do
      assert {:error, :invalid_cert_url} =
               Url.validate_signing_cert_url("not-a-url", @allowed_regions)
    end

    test "rejects empty string" do
      assert {:error, :invalid_cert_url} = Url.validate_signing_cert_url("", @allowed_regions)
    end

    test "accepts the certificate URLs AWS uses in every partition" do
      file = "SimpleNotificationService-0123456789abcdef0123456789abcdef.pem"

      for {region, host} <- [
            {"us-east-1", "sns.us-east-1.amazonaws.com"},
            {"cn-north-1", "sns.cn-north-1.amazonaws.com.cn"},
            {"cn-northwest-1", "sns.cn-northwest-1.amazonaws.com.cn"},
            {"us-gov-west-1", "sns.us-gov-west-1.amazonaws.com"},
            {"us-gov-east-1", "sns.us-gov-east-1.amazonaws.com"}
          ] do
        url = "https://#{host}/#{file}"
        path = "/" <> file

        assert {:ok, %URI{host: ^host, path: ^path, port: 443}} =
                 Url.validate_signing_cert_url(url, [region])
      end
    end

    test "rejects everything but the plain URL of a .pem file" do
      host = "sns.us-east-1.amazonaws.com"

      for url <- [
            # query
            "https://#{host}/?Action=ListTopics&x=.pem",
            "https://#{host}/?.pem",
            "https://#{host}?.pem",
            "https://#{host}/a.pem?",
            "https://#{host}/a.pem?x=.pem",
            # fragment
            "https://#{host}/?Action=ListTopics#.pem",
            "https://#{host}/#.pem",
            "https://#{host}#.pem",
            "https://#{host}/a.pem#",
            "https://#{host}/a.pem#.pem",
            # port
            "https://#{host}:8443/a.pem",
            "https://#{host}:443/a.pem",
            "https://#{host}:/a.pem",
            # userinfo
            "https://@#{host}/a.pem",
            "https://#{host}@evil.example/a.pem",
            # path
            "https://#{host}",
            "https://#{host}/",
            "https://#{host}/.pem",
            "https://#{host}/a.PEM",
            "https://#{host}/a.pem/",
            "https://#{host}//a.pem",
            "https://#{host}/./a.pem",
            "https://#{host}/b/../a.pem",
            "https://#{host}/b/a.pem",
            "https://#{host}/a;x.pem",
            # encoding
            "https://#{host}/%61.pem",
            "https://#{host}/a%2Epem",
            "https://#{host}/%3FAction=x.pem",
            "https://#{host}/a%00.pem",
            "https://#{host}/a\0.pem",
            "https://#{host}/a b.pem",
            "https://#{host}/\u00E9.pem",
            <<"https://#{host}/", 255, ".pem">>,
            "https://#{host}/a.pem\n",
            " https://#{host}/a.pem",
            "https://#{host}\n/a.pem",
            "https://#{host}\\@evil.example/a.pem",
            # scheme
            "HTTPS://#{host}/a.pem",
            "//#{host}/a.pem",
            # host
            "https://SNS.us-east-1.amazonaws.com/a.pem",
            "https://#{host}./a.pem",
            "https://sns.us-east-1.amazonaws.com.evil.example/a.pem",
            "https://sns.us-east-1xamazonaws.com/a.pem",
            "https://sns..amazonaws.com/a.pem"
          ] do
        assert {url, {:error, :invalid_cert_url}} ==
                 {url, Url.validate_signing_cert_url(url, @allowed_regions)}
      end
    end

    test "accepts every commercial region by default" do
      # https://docs.aws.amazon.com/general/latest/gr/sns.html
      regions = ~w(
        us-east-1 us-east-2 us-west-1 us-west-2
        af-south-1
        ap-east-1 ap-east-2 ap-south-1 ap-south-2
        ap-southeast-1 ap-southeast-2 ap-southeast-3 ap-southeast-4
        ap-southeast-5 ap-southeast-6 ap-southeast-7
        ap-northeast-1 ap-northeast-2 ap-northeast-3
        ca-central-1 ca-west-1
        eu-central-1 eu-central-2 eu-north-1 eu-south-1 eu-south-2
        eu-west-1 eu-west-2 eu-west-3
        il-central-1 me-central-1 me-south-1 mx-central-1
        sa-east-1 sa-west-1
      )

      defaults = ExAwsSnsVerifier.new(allowed_topic_arns: []).allowed_regions

      rejected =
        Enum.reject(regions, fn region ->
          url = "https://sns.#{region}.amazonaws.com/a.pem"
          match?({:ok, _}, Url.validate_signing_cert_url(url, defaults))
        end)

      assert rejected == []
    end
  end

  describe "validate_subscribe_url/2" do
    test "accepts valid HTTPS SNS subscribe URL" do
      url = "https://sns.us-east-1.amazonaws.com/confirm"

      assert {:ok, %URI{scheme: "https", host: "sns.us-east-1.amazonaws.com"}} =
               Url.validate_subscribe_url(url, @allowed_regions)
    end

    test "accepts subscribe URL without .pem extension" do
      url = "https://sns.us-east-1.amazonaws.com/confirm"
      assert {:ok, _} = Url.validate_subscribe_url(url, @allowed_regions)
    end

    test "rejects HTTP scheme for subscribe URL" do
      url = "http://sns.us-east-1.amazonaws.com/confirm"
      assert {:error, :invalid_subscribe_url} = Url.validate_subscribe_url(url, @allowed_regions)
    end

    test "rejects invalid host for subscribe URL" do
      url = "https://evil.example.com/confirm"
      assert {:error, :invalid_subscribe_url} = Url.validate_subscribe_url(url, @allowed_regions)
    end

    test "accepts the confirmation URL AWS sends" do
      url =
        "https://sns.us-east-1.amazonaws.com/?Action=ConfirmSubscription" <>
          "&TopicArn=arn:aws:sns:us-east-1:123456789012:MyTopic&Token=2336412f37fb687f5d51e6e2"

      assert {:ok, %URI{query: "Action=ConfirmSubscription" <> _}} =
               Url.validate_subscribe_url(url, @allowed_regions)
    end

    test "rejects ports, fragments and malformed subscribe URLs" do
      host = "sns.us-east-1.amazonaws.com"

      for url <- [
            "https://#{host}:8443/confirm",
            "https://#{host}:443/confirm",
            "https://#{host}/confirm#x",
            "https://@#{host}/confirm",
            "https://#{host}\n/confirm",
            "https://#{host}/a b",
            "https://#{host}\\@evil.example/confirm",
            "https://#{host}@evil.example/confirm"
          ] do
        assert {url, {:error, :invalid_subscribe_url}} ==
                 {url, Url.validate_subscribe_url(url, @allowed_regions)}
      end
    end

    test "rejects subscribe URL with userinfo" do
      url = "https://user:pass@sns.us-east-1.amazonaws.com/confirm"
      assert {:error, :invalid_subscribe_url} = Url.validate_subscribe_url(url, @allowed_regions)
    end
  end

  describe "hostname_regex/1" do
    test "builds regex matching allowed regions" do
      regex = Url.hostname_regex(["us-east-1", "eu-west-1"])
      assert Regex.match?(regex, "sns.us-east-1.amazonaws.com")
      assert Regex.match?(regex, "sns.eu-west-1.amazonaws.com")
      assert Regex.match?(regex, "sns.us-east-1.amazonaws.com.cn")
      refute Regex.match?(regex, "sns.ap-south-1.amazonaws.com")
      refute Regex.match?(regex, "evil.example.com")
    end

    test "takes regions literally and matches the whole host" do
      refute Regex.match?(Url.hostname_regex(["us.east.1"]), "sns.us-east-1.amazonaws.com")
      refute Regex.match?(Url.hostname_regex(["us-east-1"]), "sns.us-east-1.amazonaws.com\n")
      refute Regex.match?(Url.hostname_regex([]), "sns..amazonaws.com")
    end

    test "single region regex" do
      regex = Url.hostname_regex(["us-west-2"])
      assert Regex.match?(regex, "sns.us-west-2.amazonaws.com")
      refute Regex.match?(regex, "sns.us-east-1.amazonaws.com")
    end
  end
end
