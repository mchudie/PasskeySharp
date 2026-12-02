namespace PasskeySharp.Core;

/// <summary>COSE identifiers supported by this authenticator. The RP's offered order determines selection.</summary>
public static class PasskeyAlgorithms
{
    /// <summary>P-256 ECDSA with SHA-256 and DER WebAuthn assertion signatures.</summary>
    public const int Es256 = -7;
    /// <summary>RSA PKCS#1 v1.5 with SHA-256; newly generated keys are 2048 bits.</summary>
    public const int Rs256 = -257;
    /// <summary>EdDSA using only pure Ed25519, not Ed25519ph or Ed448.</summary>
    public const int Ed25519 = -8;

    /// <summary>Whether this exact identifier is supported; no aliasing of new COSE identifiers is performed.</summary>
    public static bool IsSupported(int algorithm) => algorithm is Es256 or Rs256 or Ed25519;
}
