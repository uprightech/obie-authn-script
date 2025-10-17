package io.jans.agama.obie.util; 

import io.jans.as.common.util.CommonUtils;
import io.jans.as.common.model.registration.Client;

import io.jans.as.model.configuration.AppConfiguration;
import io.jans.as.model.crypto.CryptoProviderFactory;
import io.jans.as.model.crypto.AbstractCryptoProvider;
import io.jans.as.model.crypto.signature.SignatureAlgorithm;

import io.jans.as.model.exception.CryptoProviderException;
import io.jans.as.model.exception.InvalidJwtException;


import io.jans.as.model.jwt.Jwt;
import io.jans.as.model.jwt.JwtHeader;
import io.jans.service.cdi.util.CdiUtil;
import io.jans.as.server.service.ClientService;

import io.jans.util.security.StringEncrypter.EncryptionException;

import java.text.MessageFormat;

import org.json.JSONObject;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;


public class JwtVerificationUtils {

    private static final String CLIENT_ID_CLAIM = "client_id";
    private static final String KEY_ID_CLAIM = "kid";
    private static final Logger log = LoggerFactory.getLogger(JwtVerificationUtils.class);

    public static JwtVerificationResult verifyJwt(String rawjwt) {

        try {

            //AppConfiguration appconfig = CdiUtil.bean(AppConfiguration.class);
            AbstractCryptoProvider cryptoprovider = CdiUtil.bean(AbstractCryptoProvider.class);
            Jwt jwt = Jwt.parse(rawjwt);
            String client_id = jwt.getClaims().getClaimAsString(CLIENT_ID_CLAIM);
            ClientService clientservice  = CdiUtil.bean(ClientService.class);
            Client client = clientservice.getClient(client_id);
            if(client == null) {
                return JwtVerificationResult.genericVerificationError(
                    MessageFormat.format("Jwt verification failed. Client with client_id {0} not found",client_id)
                );
            }
            String clientsecret = clientservice.decryptSecret(client.getClientSecret());
            JSONObject jwks = CommonUtils.getJwks(client);
            if (jwks == null) {
                return JwtVerificationResult.genericVerificationError(
                    MessageFormat.format("Jwt verification failed. Client {0} has no jwks",client_id)
                );
            }
            final JwtHeader jwtheader = jwt.getHeader();
            final String keyId = jwtheader.getKeyId();
            final SignatureAlgorithm signatureAlg = jwtheader.getSignatureAlgorithm();
            final String [] jwtParts = rawjwt.split("\\.");
            final String signingInput = jwtParts[0] + "." + jwtParts[1];
            final String encodedSignature = jwtParts[2];
            final boolean result = cryptoprovider.verifySignature(signingInput,encodedSignature,keyId,jwks,clientsecret,signatureAlg);
            if(result) {
                return JwtVerificationResult.verificationSuccess();
            }else {
                return JwtVerificationResult.genericVerificationError(
                    "Jwt verification failed. Cryptographic provider failed to validate the jwt"
                );
            }
            
        }catch(InvalidJwtException | EncryptionException | CryptoProviderException  e) {
            return JwtVerificationResult.exceptionOccured(e);   
        }
    }
}
