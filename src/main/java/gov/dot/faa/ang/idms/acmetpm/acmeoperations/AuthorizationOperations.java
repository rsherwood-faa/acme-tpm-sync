package gov.dot.faa.ang.idms.acmetpm.acmeoperations;

import module java.base;

import org.shredzone.acme4j.exception.AcmeException;
import org.shredzone.acme4j.Order;
import org.shredzone.acme4j.Authorization;
import org.shredzone.acme4j.Status;

import gov.dot.faa.ang.idms.acmetpm.AcmeTpmException;

public class AuthorizationOperations {
    public List<Authorization> getPendingAuthorizations(List<Authorization> authorizations) {
        return authorizations
                .stream()
                .filter(authz -> authz.getStatus().equals(Status.PENDING))
                .toList();
    }

    public List<Authorization> getValidAuthorizations(List<Authorization> authorizations) {
        return authorizations
                .stream()
                .filter(authz -> authz.getStatus().equals(Status.VALID))
                .toList();
    }

    /**
     * Retrieve and process authorizations associated with an order in PENDING
     * state.
     * 
     * @param authorizations
     * @return
     * @throws AcmeTpmException
     */
    private ArrayList<String> processAuthorizations(List<Authorization> authorizations) throws AcmeTpmException {
        var authorizationProcessingResults = new ArrayList<String>();
        for (var authorization : authorizations) {
            // See if the authorization has expired
            Instant expiration;
            var optExpiration = authorization.getExpires();
            if (optExpiration.isPresent()) {
                expiration = optExpiration.get();
                if (expiration.isBefore(Instant.now())) {
                    authorizationProcessingResults.add("Authorization expired at " + expiration + ". Cancelling.");
                    authorizationProcessingResults.addAll(cancelAuthorization(authorization));
                    return authorizationProcessingResults;
                }
            }

            // Check the status of the authorization
            switch (authorization.getStatus()) {
                case PENDING:
                    String domain = authorization.getIdentifier().getValue();
                    authorizationProcessingResults.add("  AUTHORIZATION for " + domain);
                    // if (apacheConfig.hostnameExists(domain)) {
                    // authorizationProcessingResults.addAll(processChallenges(domain,
                    // authorization.getChallenges()));
                    // } else {
                    // authorizationProcessingResults
                    // .add(" Could not find vHost for " + domain + ". Skipping authorizaitons.");
                    // }

                    break;
                case EXPIRED:
                    // retry order?
                    break;
                case DEACTIVATED:
                    // retry order?
                    break;
                case REVOKED:
                    // retry order?
                    break;
                case INVALID:
                    // retry order?
                    break;
                case VALID:
                    // wait and then end, so that the calling function can retry
                    break;
                default:
                    throw new AcmeTpmException(
                            "Unrecognized authorization status: " + authorization.getStatus().toString());
            }
        }
        return authorizationProcessingResults;
    }

    private ArrayList<String> getAuthorizationInfo(Authorization authorization) {
        var authorizationInfoStrings = new ArrayList<String>();
        authorizationInfoStrings.add("AUTHORIZATION");
        authorizationInfoStrings.add("Status: " + authorization.getStatus());
        var expiration = authorization.getExpires();
        if (expiration.isPresent()) {
            authorizationInfoStrings.add("Authorization expiration: " + expiration.get());
        }
        authorizationInfoStrings.add("Authorization Identifier: " + authorization.getIdentifier().getValue());
        for (var challenge : authorization.getChallenges()) {
            authorizationInfoStrings.add("CHALLENGE");
            authorizationInfoStrings.add("Status: " + challenge.getStatus());
            var error = challenge.getError();
            if (error.isPresent()) {
                authorizationInfoStrings.add("Errors: " + error.get());
            }
        }
        return authorizationInfoStrings;
    }

    private ArrayList<String> cancelAuthorization(Authorization authorization) throws AcmeTpmException {
        var cancelAuthorizationResults = new ArrayList<String>();
        try {
            authorization.deactivate();
            cancelAuthorizationResults.add("Successfully cancelled authorization.");
            // var cleanupChallengesResults = cleanupChallenges(authorization.getIdentifier().getValue(),
            //         authorization.getChallenges());
            // cancelAuthorizationResults.addAll(cleanupChallengesResults);
        } catch (AcmeException e) {
            throw new AcmeTpmException("Unable to cancel authorization for order.");
        }
        return cancelAuthorizationResults;
    }
}
