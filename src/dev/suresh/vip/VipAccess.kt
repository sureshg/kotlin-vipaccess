package dev.suresh.vip

import com.osmerion.kotlin.io.encoding.Base32
import dev.suresh.vip.TokenResult.*
import dev.whyoleg.cryptography.CryptographyProvider
import dev.whyoleg.cryptography.algorithms.AES
import dev.whyoleg.cryptography.algorithms.HMAC
import dev.whyoleg.cryptography.algorithms.SHA1
import dev.whyoleg.cryptography.algorithms.SHA256
import io.github.oshai.kotlinlogging.KotlinLogging
import io.ktor.client.*
import io.ktor.client.call.*
import io.ktor.client.plugins.*
import io.ktor.client.plugins.contentnegotiation.*
import io.ktor.client.plugins.logging.*
import io.ktor.client.request.*
import io.ktor.client.request.forms.*
import io.ktor.client.statement.*
import io.ktor.http.*
import io.ktor.serialization.kotlinx.xml.*
import io.ktor.util.*
import kotlin.io.encoding.Base64
import kotlin.math.pow
import kotlin.time.Clock
import kotlinx.coroutines.*
import kotlinx.io.Buffer
import kotlinx.io.readByteArray
import nl.adaptivity.xmlutil.XmlDeclMode
import nl.adaptivity.xmlutil.serialization.XML

public class VipAccess(
    private val clientId: String = "kotlin-vipaccess",
    timeout: Timeout = Timeout(),
    retry: Retry = Retry(),
) : AutoCloseable {

  private val log = KotlinLogging.logger {}

  private val hmac = CryptographyProvider.Default.get(HMAC)

  private val aes = CryptographyProvider.Default.get(AES.CBC)

  /**
   * Publicly known HMAC-SHA256 key used by all VIP Access clients to sign provisioning requests.
   * Extracted from Symantec's official client.
   */
  private val HMAC_KEY =
      "dd0ba692c38aa3a993a3aa26968cd9c2aa2aa2cb23b7c2d2aaaf8f8fc9a0a9a1".hexToByteArray()

  /**
   * Publicly known AES-128 key used by all VIP Access clients to decrypt OTP secrets from
   * provisioning responses. The security comes from the server-generated random secret, not this
   * transport encryption key.
   */
  private val AES_KEY = "01ad9bc682a3aa93a9a3239a86d6ccd9".hexToByteArray()

  private val xml = XML {
    indent = 2
    autoPolymorphic = true
    xmlDeclMode = XmlDeclMode.Auto
    recommended {
      ignoreNamespaces()
      ignoreUnknownChildren()
    }
  }

  private val client = HttpClient {
    install(ContentNegotiation) { xml(xml) }
    install(HttpRequestRetry) {
      maxRetries = retry.maxRetries
      retryOnException(retryOnTimeout = true)
      retryOnServerErrors()
      exponentialDelay(maxDelayMs = retry.maxDelay.inWholeMilliseconds)
    }

    install(HttpTimeout) {
      requestTimeoutMillis = timeout.request.inWholeMilliseconds
      connectTimeoutMillis = timeout.connect.inWholeMilliseconds
      socketTimeoutMillis = timeout.socket.inWholeMilliseconds
    }

    install(Logging) {
      level =
          when {
            log.isDebugEnabled() -> ALL
            log.isLoggingOff() -> NONE
            else -> INFO
          }

      logger =
          object : Logger {
            override fun log(message: String) {
              log.info { message }
            }
          }
      format = OkHttp
      sanitizeHeader { header -> header == HttpHeaders.Authorization }
    }

    followRedirects = true

    expectSuccess = true

    install(DefaultRequest) {
      headers.append(HttpHeaders.ContentType, ContentType.Application.Xml.toString())
    }
  }

  /**
   * Provisions a new VIP Access credential from Symantec's server.
   *
   * @param tokenModel Token model type (default: "SYMC")
   * @return Token with generated ID and secret for OTP generation
   */
  public suspend fun provision(tokenModel: String = "SYMC"): Token {
    log.info { "Provisioning Semantic VIP credential..." }
    val timestamp = Clock.System.now().epochSeconds
    val signedData = hmacSha256("$timestamp${timestamp}BOARDID${clientId}Symantec")
    val req =
        """
         <?xml version="1.0" encoding="UTF-8" ?>
         <GetSharedSecret Id="$timestamp" Version="2.0"
             xmlns="http://www.verisign.com/2006/08/vipservice"
             xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">
             <TokenModel>$tokenModel</TokenModel>
             <ActivationCode></ActivationCode>
             <OtpAlgorithm type="HMAC-SHA1-TRUNC-6DIGITS"/>
             <SharedSecretDeliveryMethod>HTTPS</SharedSecretDeliveryMethod>
             <Extension extVersion="auth" xsi:type="vip:ProvisionInfoType"
                 xmlns:vip="http://www.verisign.com/2006/08/vipservice">
                 <AppHandle>iMac010200</AppHandle>
                 <ClientIDType>BOARDID</ClientIDType>
                 <ClientID>$clientId</ClientID>
                 <DistChannel>Symantec</DistChannel>
                 <ClientTimestamp>$timestamp</ClientTimestamp>
                 <Data>${Base64.encode(signedData)}</Data>
             </Extension>
         </GetSharedSecret>
        """
            .trimIndent()

    val res =
        client
            .post("https://services.vip.symantec.com/prov") { setBody(req) }
            .body<GetSharedSecretResponse>()

    log.info { "Provisioning response: $res" }
    require(res.Status.StatusMessage == "Success") {
      "Provisioning failed: ${res.Status.StatusMessage}"
    }

    val secret = res.SecretContainer.Device.Secret
    val iv = Base64.decode(res.SecretContainer.EncryptionMethod.IV)
    val cipher = Base64.decode(secret.Data.Cipher)
    val usage = secret.Usage

    val [_, algo, _, digitsStr] = usage.AI.type.split("-")
    require(digitsStr.endsWith("DIGITS")) { "Unknown algorithm: ${usage.AI.type}" }

    return Token(
        id = secret.Id,
        secret = Base64.encode(decryptAes(cipher, iv)),
        period = usage.TimeStep ?: 30,
        counter = usage.Counter,
        algorithm = algo.lowercase(),
        digits = digitsStr.removeSuffix("DIGITS").toInt(),
    )
  }

  private suspend fun hmacSha256(data: String): ByteArray {
    val hmacSha256 = hmac.keyDecoder(SHA256).decodeFromByteArray(RAW, HMAC_KEY)
    return hmacSha256.signatureGenerator().generateSignature(data.encodeToByteArray())
  }

  private suspend fun decryptAes(cipherText: ByteArray, iv: ByteArray): ByteArray {
    val key = aes.keyDecoder().decodeFromByteArray(RAW, AES_KEY)
    return key.cipher(padding = true).decryptWithIv(iv = iv, ciphertext = cipherText)
  }

  /**
   * Generates an HOTP code (RFC 4226).
   *
   * HOTP Algorithm:
   * 1. Generate HMAC-SHA1 hash of the counter value
   * 2. Dynamic Truncation: Extract a 4-byte substring from the hash
   *     - Use last 4 bits of hash as offset (0-15)
   *     - Read 4 bytes starting at that offset as a big-endian integer
   *     - Clear the sign bit (AND with 0x7FFFFFFF) to get a 31-bit positive number
   * 3. Convert to decimal: Take modulo 10^digits to get the final OTP
   *
   * Example: If hash ends with 0x5A and offset=10, read bytes at positions 10-13, combine them into
   * an integer, then take last 6 digits.
   *
   * @param secret Shared secret key (decoded from Base64)
   * @param counter Moving factor (for TOTP, this is timestamp/period)
   * @param digits Number of digits in the OTP (6, 7, or 8)
   * @return OTP code as a zero-padded string
   */
  private suspend fun generateHotp(secret: ByteArray, counter: Long, digits: Int): String {
    // Step 1: Generate HMAC-SHA1 hash
    val hmacSha1 = hmac.keyDecoder(SHA1).decodeFromByteArray(RAW, secret)

    val buf = Buffer()
    buf.writeLong(counter)
    val hash = hmacSha1.signatureGenerator().generateSignature(buf.readByteArray())

    // Step 2: Dynamic truncation (RFC 4226 Section 5.3)
    val offset = hash.last().toInt() and 0x0F
    val sBits = Buffer()
    sBits.write(source = hash, startIndex = offset, endIndex = offset + 4)
    val truncated = sBits.readInt() and 0x7FFFFFFF

    val divisor = 10.0.pow(digits).toInt()
    return (truncated % divisor).toString().padStart(digits, '0')
  }

  private suspend fun generateHotp(token: Token, counter: Long): String =
      generateHotp(Base64.decode(token.secret), counter, token.digits)

  private suspend fun generateTotp(token: Token, timestamp: Long): String =
      generateHotp(token, timestamp / token.period)

  public suspend fun generateOtp(
      token: Token,
      timestamp: Long = Clock.System.now().epochSeconds,
  ): String =
      when (token.type) {
        "hotp" -> generateHotp(token, requireNotNull(token.counter))
        else -> generateTotp(token, timestamp)
      }

  /**
   * Generates an OTP URI (otpauth://) compatible with authenticator apps.
   *
   * @param token Token configuration
   * @param issuer Issuer name (default: client ID)
   * @param accountName Account name (default: token ID)
   * @return OTP URI string
   */
  public fun otpUri(
      token: Token,
      issuer: String = clientId,
      accountName: String = token.id,
  ): String {
    val secret = Base32.encode(Base64.decode(token.secret))
    val params = buildString {
      append("secret=$secret")
      append("&issuer=$issuer")
      if (token.algorithm.uppercase() != "SHA1") append("&algorithm=${token.algorithm.uppercase()}")
      if (token.digits != 6) append("&digits=${token.digits}")
      when (token.type) {
        "hotp" -> append("&counter=${token.counter}")
        else -> if (token.period != 30) append("&period=${token.period}")
      }
    }
    return "otpauth://${token.type}/$issuer:$accountName?$params"
  }

  /**
   * Validates token using Symantec's otpCheck endpoint.
   *
   * @param token Token to validate
   * @param timestamp Unix timestamp (default: current time)
   * @return Token validation result
   */
  public suspend fun verifyToken(
      token: Token,
      timestamp: Long = Clock.System.now().epochSeconds,
  ): TokenResult =
      try {
        val otp = generateOtp(token, timestamp)
        val response =
            client.submitForm(
                url = "https://vip.symantec.com/otpCheck",
                formParameters =
                    parameters {
                      appendAll(otp.formParams("cr"))
                      append("cred", token.id)
                      append("continue", "otp_check")
                    },
            )

        response.bodyAsText().toTokenResult(token.advanced(1))
      } catch (e: Exception) {
        if (e is CancellationException) {
          currentCoroutineContext().ensureActive()
        }
        log.error(e) { "Token check failed" }
        Failed(e.message ?: "Unknown error")
      }

  /**
   * Syncs the token with Symantec's server using two consecutive OTPs.
   *
   * Note: For TOTP tokens, this will fail if performed less than 2 periods after the last sync or
   * check.
   *
   * @param token Token to sync
   * @param timestamp Unix timestamp (default: current time)
   * @return Token sync result
   */
  public suspend fun syncToken(
      token: Token,
      timestamp: Long = Clock.System.now().epochSeconds,
  ): TokenResult =
      try {
        val [otp1, otp2] =
            when (token.type) {
              "hotp" -> {
                requireNotNull(token.counter)
                generateHotp(token, token.counter) to generateHotp(token, token.counter + 1)
              }

              else ->
                  generateTotp(token, timestamp - token.period) to generateTotp(token, timestamp)
            }

        val response =
            client.submitForm(
                url = "https://vip.symantec.com/otpSync",
                formParameters =
                    parameters {
                      appendAll(otp1.formParams("cr"))
                      appendAll(otp2.formParams("ncr"))
                      append("cred", token.id)
                      append("continue", "otp_sync")
                    },
            )

        response.bodyAsText().toTokenResult(token.advanced(2))
      } catch (e: Exception) {
        if (e is CancellationException) {
          currentCoroutineContext().ensureActive()
        }
        log.error(e) { "Token sync failed" }
        Failed(e.message ?: "Unknown error")
      }

  override fun close(): Unit = client.close()
}

/** Converts OTP to Symantec VIP form format: "123456" → {cr1: "1", cr2: "2", ..., cr6: "6"} */
private fun String.formParams(prefix: String) = mapIndexed { i, c ->
  "$prefix${i + 1}" to c.toString()
}
    .toMap()

/** Maps a Symantec OTP endpoint response to a [TokenResult]. */
private fun String.toTokenResult(success: Token) =
    when {
      ["VIP Credential is working correctly", "VIP Credential is successfully synced"].any {
        it in this
      } -> Success(success)

      "VIP credential needs to be sync" in this -> NeedsSync
      else -> Failed("Unexpected response: $this")
    }
