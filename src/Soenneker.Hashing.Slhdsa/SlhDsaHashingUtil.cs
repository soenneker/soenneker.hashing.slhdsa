using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.Pkcs;
using Org.BouncyCastle.X509;
using Soenneker.Extensions.Arrays.Bytes;
using Soenneker.Extensions.String;
using Org.BouncyCastle.Crypto.Parameters;
using System;
using System.Buffers;
using System.Text;
using Soenneker.Hashing.Slhdsa.Enums;
using System.Diagnostics.Contracts;
using System.Security.Cryptography;

namespace Soenneker.Hashing.Slhdsa;

/// <summary>
/// Generates SLH-DSA keys, signs UTF-8 messages, and verifies signatures.
/// </summary>
public static class SlhDsaHashingUtil
{
    /// <summary>
    /// Generates a new SLH-DSA key pair.
    /// </summary>
    /// <returns>Tuple containing the private and public keys as Base64 strings.</returns>
    public static (string PrivateKey, string PublicKey) GenerateKeyPair() => GenerateKeyPair(SlhDsaParameterType.SLH_DSA_SHAKE_128F);

    /// <summary>
    /// Generates a new SLH-DSA key pair.
    /// </summary>
    /// <param name="parameterType">Parameter Type for the generate key pair operation.</param>
    /// <returns>Tuple containing the private and public keys as Base64 strings.</returns>
    public static (string PrivateKey, string PublicKey) GenerateKeyPair(SlhDsaParameterType parameterType)
    {
        SlhDsaParameters slhDsaParameters = GetParametersFromEnum(parameterType);

        return GenerateKeyPair(slhDsaParameters);
    }

    /// <summary>
    /// Generates a new SLH-DSA key pair.
    /// </summary>
    /// <param name="slhDsaParameters">Slh Dsa Parameters for the generate key pair operation.</param>
    /// <returns>Tuple containing the private and public keys as Base64 strings.</returns>
    public static (string PrivateKey, string PublicKey) GenerateKeyPair(SlhDsaParameters slhDsaParameters)
    {
        var secureRandom = new SecureRandom();

        // Initialize the key pair generator with specific SLH-DSA parameters
        var parameters = new SlhDsaKeyGenerationParameters(secureRandom, slhDsaParameters);

        // Initialize the key pair generator
        IAsymmetricCipherKeyPairGenerator keyPairGenerator = GeneratorUtilities.GetKeyPairGenerator("SLH-DSA");
        keyPairGenerator.Init(parameters);

        // Generate key pair
        AsymmetricCipherKeyPair keyPair = keyPairGenerator.GenerateKeyPair();

        // Serialize keys and encode as Base64
        string privateKeyBase64 = PrivateKeyInfoFactory.CreatePrivateKeyInfo(keyPair.Private).GetEncoded().ToBase64String();
        string publicKeyBase64 = SubjectPublicKeyInfoFactory.CreateSubjectPublicKeyInfo(keyPair.Public).GetEncoded().ToBase64String();

        return (privateKeyBase64, publicKeyBase64);
    }

    /// <summary>
    /// Signs a message using the provided SLH-DSA private key.
    /// </summary>
    /// <param name="message">The message to sign.</param>
    /// <param name="privateKeyBase64">The private key in Base64 format.</param>
    /// <returns>The signature as a Base64 string.</returns>
    public static string SignMessage(string message, string privateKeyBase64) => SignMessage(message, privateKeyBase64, SlhDsaParameterType.SLH_DSA_SHAKE_128F);

    /// <summary>
    /// Signs a message using the provided SLH-DSA private key.
    /// </summary>
    /// <param name="message">The message to sign.</param>
    /// <param name="privateKeyBase64">The private key in Base64 format.</param>
    /// <param name="parameterType">The SLH-DSA parameter type.</param>
    /// <returns>The signature as a Base64 string.</returns>
    public static string SignMessage(string message, string privateKeyBase64, SlhDsaParameterType parameterType)
    {
        return SignMessage(message, privateKeyBase64, parameterType.Value);
    }

    /// <summary>
    /// Signs a message using the provided SLH-DSA private key.
    /// </summary>
    /// <param name="message">The message to sign.</param>
    /// <param name="privateKeyBase64">The private key in Base64 format.</param>
    /// <param name="parameterType"></param>
    /// <returns>The signature as a Base64 string.</returns>
    public static string SignMessage(string message, string privateKeyBase64, string parameterType)
    {
        byte[] privateKeyBytes = privateKeyBase64.ToBytesFromBase64();
        byte[] signature = [];

        try
        {
            AsymmetricKeyParameter privateKey = PrivateKeyFactory.CreateKey(privateKeyBytes);
            ISigner signer = SignerUtilities.GetSigner(parameterType);
            signer.Init(true, privateKey);

            AppendMessage(signer, message);
            signature = signer.GenerateSignature();

            return signature.ToBase64String();
        }
        finally
        {
            CryptographicOperations.ZeroMemory(privateKeyBytes);
            CryptographicOperations.ZeroMemory(signature);
        }
    }

    /// <summary>
    /// Verifies a signature against a message using the provided SLH-DSA public key.
    /// </summary>
    /// <param name="message">The original message.</param>
    /// <param name="signatureBase64">The signature in Base64 format.</param>
    /// <param name="publicKeyBase64">The public key in Base64 format.</param>
    /// <param name="parameterType">The SLH-DSA parameter type.</param>
    /// <returns>True if the signature is valid; otherwise, false.</returns>
    [Pure]
    public static bool VerifySignature(string message, string signatureBase64, string publicKeyBase64, string parameterType)
    {
        if (message is null || signatureBase64 is null || publicKeyBase64 is null || parameterType is null || signatureBase64.Length > 150_000 ||
            publicKeyBase64.Length > 4096 || parameterType.Length > 64)
        {
            return false;
        }

        byte[] publicKeyBytes = [];
        byte[] signature = [];

        try
        {
            publicKeyBytes = publicKeyBase64.ToBytesFromBase64();
            AsymmetricKeyParameter publicKey = PublicKeyFactory.CreateKey(publicKeyBytes);
            ISigner signer = SignerUtilities.GetSigner(parameterType);
            signer.Init(false, publicKey);

            AppendMessage(signer, message);

            signature = signatureBase64.ToBytesFromBase64();

            return signer.VerifySignature(signature);
        }
        catch
        {
            return false;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(publicKeyBytes);
            CryptographicOperations.ZeroMemory(signature);
        }
    }

    /// <summary>
    /// Verifies a signature against a message using the provided SLH-DSA public key.
    /// </summary>
    /// <param name="message">The original message.</param>
    /// <param name="signatureBase64">The signature in Base64 format.</param>
    /// <param name="publicKeyBase64">The public key in Base64 format.</param>
    /// <returns>True if the signature is valid; otherwise, false.</returns>
    [Pure]
    public static bool VerifySignature(string message, string signatureBase64, string publicKeyBase64) =>
        VerifySignature(message, signatureBase64, publicKeyBase64, SlhDsaParameterType.SLH_DSA_SHAKE_128F);

    /// <summary>
    /// Verifies a signature against a message using the provided SLH-DSA public key.
    /// </summary>
    /// <param name="message">The original message.</param>
    /// <param name="signatureBase64">The signature in Base64 format.</param>
    /// <param name="publicKeyBase64">The public key in Base64 format.</param>
    /// <param name="parameterType">The SLH-DSA parameter type.</param>
    /// <returns>True if the signature is valid; otherwise, false.</returns>
    [Pure]
    public static bool VerifySignature(string message, string signatureBase64, string publicKeyBase64, SlhDsaParameterType parameterType)
    {
        return VerifySignature(message, signatureBase64, publicKeyBase64, parameterType.Value);
    }

    private static void AppendMessage(ISigner signer, string message)
    {
        int size = Encoding.UTF8.GetByteCount(message.AsSpan());
        byte[]? rented = null;
        Span<byte> bytes = size <= 512 ? stackalloc byte[size] : (rented = ArrayPool<byte>.Shared.Rent(size)).AsSpan(0, size);
        try
        {
            Encoding.UTF8.GetBytes(message.AsSpan(), bytes);
            signer.BlockUpdate(bytes);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);
            if (rented is not null)
                ArrayPool<byte>.Shared.Return(rented);
        }
    }

    private static SlhDsaParameters GetParametersFromEnum(SlhDsaParameterType parameterType)
    {
        return parameterType.Name switch
        {
            nameof(SlhDsaParameterType.SLH_DSA_SHA2_128S) => SlhDsaParameters.slh_dsa_sha2_128s,
            nameof(SlhDsaParameterType.SLH_DSA_SHAKE_128S) => SlhDsaParameters.slh_dsa_shake_128s,
            nameof(SlhDsaParameterType.SLH_DSA_SHA2_128F) => SlhDsaParameters.slh_dsa_sha2_128f,
            nameof(SlhDsaParameterType.SLH_DSA_SHAKE_128F) => SlhDsaParameters.slh_dsa_shake_128f,
            nameof(SlhDsaParameterType.SLH_DSA_SHA2_192S) => SlhDsaParameters.slh_dsa_sha2_192s,
            nameof(SlhDsaParameterType.SLH_DSA_SHAKE_192S) => SlhDsaParameters.slh_dsa_shake_192s,
            nameof(SlhDsaParameterType.SLH_DSA_SHA2_192F) => SlhDsaParameters.slh_dsa_sha2_192f,
            nameof(SlhDsaParameterType.SLH_DSA_SHAKE_192F) => SlhDsaParameters.slh_dsa_shake_192f,
            nameof(SlhDsaParameterType.SLH_DSA_SHA2_256S) => SlhDsaParameters.slh_dsa_sha2_256s,
            nameof(SlhDsaParameterType.SLH_DSA_SHAKE_256S) => SlhDsaParameters.slh_dsa_shake_256s,
            nameof(SlhDsaParameterType.SLH_DSA_SHA2_256F) => SlhDsaParameters.slh_dsa_sha2_256f,
            nameof(SlhDsaParameterType.SLH_DSA_SHAKE_256F) => SlhDsaParameters.slh_dsa_shake_256f,
            nameof(SlhDsaParameterType.SLH_DSA_SHA2_128S_WITH_SHA256) => SlhDsaParameters.slh_dsa_sha2_128s_with_sha256,
            nameof(SlhDsaParameterType.SLH_DSA_SHAKE_128S_WITH_SHAKE128) => SlhDsaParameters.slh_dsa_shake_128s_with_shake128,
            nameof(SlhDsaParameterType.SLH_DSA_SHA2_128F_WITH_SHA256) => SlhDsaParameters.slh_dsa_sha2_128f_with_sha256,
            nameof(SlhDsaParameterType.SLH_DSA_SHAKE_128F_WITH_SHAKE128) => SlhDsaParameters.slh_dsa_shake_128f_with_shake128,
            nameof(SlhDsaParameterType.SLH_DSA_SHA2_192S_WITH_SHA512) => SlhDsaParameters.slh_dsa_sha2_192s_with_sha512,
            nameof(SlhDsaParameterType.SLH_DSA_SHAKE_192S_WITH_SHAKE256) => SlhDsaParameters.slh_dsa_shake_192s_with_shake256,
            nameof(SlhDsaParameterType.SLH_DSA_SHA2_192F_WITH_SHA512) => SlhDsaParameters.slh_dsa_sha2_192f_with_sha512,
            nameof(SlhDsaParameterType.SLH_DSA_SHAKE_192F_WITH_SHAKE256) => SlhDsaParameters.slh_dsa_shake_192f_with_shake256,
            nameof(SlhDsaParameterType.SLH_DSA_SHA2_256S_WITH_SHA512) => SlhDsaParameters.slh_dsa_sha2_256s_with_sha512,
            nameof(SlhDsaParameterType.SLH_DSA_SHAKE_256S_WITH_SHAKE256) => SlhDsaParameters.slh_dsa_shake_256s_with_shake256,
            nameof(SlhDsaParameterType.SLH_DSA_SHA2_256F_WITH_SHA512) => SlhDsaParameters.slh_dsa_sha2_256f_with_sha512,
            nameof(SlhDsaParameterType.SLH_DSA_SHAKE_256F_WITH_SHAKE256) => SlhDsaParameters.slh_dsa_shake_256f_with_shake256,
            _ => throw new ArgumentException($"Invalid SLH-DSA parameter type: {parameterType.Name}", nameof(parameterType))
        };
    }
}
