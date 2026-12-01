using System.Buffers.Binary;
using System.Buffers.Text;
using System.Formats.Asn1;
using System.Formats.Cbor;
using System.Security.Cryptography;
using System.Text;

namespace PasskeySharp.Core.Tests;

public sealed class EncodingTests
{
    [Fact]
    public void CosePublicKeyMatchesIndependentP256GeneratorVector()
    {
        const string x = "6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296";
        const string y = "4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5";
        var key = new ECParameters { Q = new ECPoint { X = Convert.FromHexString(x), Y = Convert.FromHexString(y) } };
        var expected = Convert.FromHexString("a5010203262001215820" + x + "225820" + y);
        Assert.Equal(expected, AuthenticatorEncoding.EncodePublicKey(key));
    }

    [Theory]
    [InlineData(false, 0x49, 0x09)]
    [InlineData(true, 0x4d, 0x0d)]
    public async Task RegistrationAndAssertionHaveCorrectFlagsCounterAaguidAndDerSignature(bool verified, int registrationFlags, int assertionFlags)
    {
        using var store = new InMemoryCredentialStore();
        var auth = new SoftwareAuthenticator(store, new TestInteraction { Verified = verified });
        var registration = await auth.MakeCredentialAsync(Requests.Create(), TestContext.Current.CancellationToken);
        var reader = new CborReader(registration.AttestationObject, CborConformanceMode.Ctap2Canonical);
        Assert.Equal(3, reader.ReadStartMap());
        byte[]? data = null;
        for (var i = 0; i < 3; i++)
        {
            switch (reader.ReadTextString())
            {
                case "fmt": Assert.Equal("none", reader.ReadTextString()); break;
                case "attStmt": Assert.Equal(0, reader.ReadStartMap()); reader.ReadEndMap(); break;
                case "authData": data = reader.ReadByteString(); break;
                default: Assert.Fail("Unexpected attestation field."); break;
            }
        }
        reader.ReadEndMap();
        Assert.Equal(0, reader.BytesRemaining);
        Assert.NotNull(data);
        Assert.Equal(data, registration.AuthenticatorData);
        Assert.Equal(-7, registration.PublicKeyAlgorithm);
        Assert.Equal(SHA256.HashData(Encoding.UTF8.GetBytes("example.com")), data[..32]);
        Assert.Equal(registrationFlags, data[32]);
        Assert.Equal(0u, BinaryPrimitives.ReadUInt32BigEndian(data.AsSpan(33, 4)));
        Assert.Equal(new byte[16], data[37..53]);
        Assert.Equal(32, BinaryPrimitives.ReadUInt16BigEndian(data.AsSpan(53, 2)));
        Assert.Equal(Base64Url.DecodeFromChars(registration.CredentialId), data[55..87]);

        var cose = new CborReader(data.AsMemory(87), CborConformanceMode.Ctap2Canonical);
        Assert.Equal(5, cose.ReadStartMap());
        Assert.Equal(1, cose.ReadInt32()); Assert.Equal(2, cose.ReadInt32());
        Assert.Equal(3, cose.ReadInt32()); Assert.Equal(-7, cose.ReadInt32());
        Assert.Equal(-1, cose.ReadInt32()); Assert.Equal(1, cose.ReadInt32());
        Assert.Equal(-2, cose.ReadInt32()); var x = cose.ReadByteString();
        Assert.Equal(-3, cose.ReadInt32()); var y = cose.ReadByteString();
        cose.ReadEndMap(); Assert.Equal(0, cose.BytesRemaining);
        using var publicKey = ECDsa.Create(new ECParameters { Curve = ECCurve.NamedCurves.nistP256, Q = new ECPoint { X = x, Y = y } });

        for (var i = 0; i < 3; i++)
        {
            var assertion = await auth.GetAssertionAsync(Requests.Get(), TestContext.Current.CancellationToken);
            Assert.Equal(37, assertion.AuthenticatorData.Length);
            Assert.Equal(assertionFlags, assertion.AuthenticatorData[32]);
            Assert.Equal(0u, BinaryPrimitives.ReadUInt32BigEndian(assertion.AuthenticatorData.AsSpan(33, 4)));
            var der = new AsnReader(assertion.Signature, AsnEncodingRules.DER);
            var sequence = der.ReadSequence();
            Assert.True(sequence.ReadInteger() > 0); Assert.True(sequence.ReadInteger() > 0);
            sequence.ThrowIfNotEmpty(); der.ThrowIfNotEmpty();
            var target = assertion.AuthenticatorData.Concat(Requests.Hash).ToArray();
            Assert.True(publicKey.VerifyData(target, assertion.Signature, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence));
            target[^1] ^= 1;
            Assert.False(publicKey.VerifyData(target, assertion.Signature, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence));
        }
    }

    [Fact]
    public void CredentialAndUserIdLimitsAreNotConfused()
    {
        var longId = Base64Url.EncodeToString(new byte[1023]);
        var request = Requests.Get(allow: [longId]);
        Assert.Single(request.AllowCredentialIds);
        Assert.Throws<PasskeyException>(() => Requests.Get(allow: [Base64Url.EncodeToString(new byte[1024])]));
    }
}
