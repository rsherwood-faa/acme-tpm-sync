package gov.dot.faa.ang.idms.acmetpm.acmeoperations;

import module java.base;

import org.shredzone.acme4j.challenge.Challenge;
import org.shredzone.acme4j.challenge.Http01Challenge;
import org.shredzone.acme4j.exception.AcmeException;

import gov.dot.faa.ang.idms.acmetpm.AcmeTpmException;
import gov.dot.faa.ang.idms.acmetpm.webserver.ChallengePublisher;

public class ChallengeOperations {
    private ArrayList<String> cleanupChallenges(String domain, List<Challenge> challenges) throws AcmeTpmException {
        var cleanupChallengesResults = new ArrayList<String>();
        for (var challenge : challenges) {
            switch (challenge.getType()) {
                case "http-01":
                    cleanupChallengesResults.add("Deleting challenge file for domain " + domain);
                    var challengeToken = ((Http01Challenge) challenge).getToken();
                    // ApacheChallengePublisher.deleteAuthzFile(Path.of(apacheConfig.getDocumentRootforHostname(domain)),
                    //         challengeToken);
                    break;
                // Can't process DNS challenges until proxy is completed.
                case "dns-01":
                    // challengeResponses.add(processDnsChallenge(domain, (Dns01Challenge)
                    // challenge));
                    cleanupChallengesResults.add("     J/K we don't do that yet");
                    break;
                default:
                    cleanupChallengesResults
                            .add("     Challenge type " + challenge.getType() + " unrecognized or unimplemented.");
            }
        }
        return cleanupChallengesResults;
    }

    /**
     * Process challenges associated with an authorization in the PENDING state.
     * 
     * @param domain
     * @param challenges
     * @return
     * @throws AcmeTpmException
     */
    private ArrayList<String> processChallenges(String domain, List<Challenge> challenges) throws AcmeTpmException {
        var challengeProcessingResults = new ArrayList<String>();
        for (var challenge : challenges) {
            switch (challenge.getStatus()) {
                case PROCESSING:
                    challengeProcessingResults.add("   CHALLENGE: Status PROCESSING. Will check again on next run.");
                    break;
                case INVALID:
                    challengeProcessingResults
                            .add("   CHALLENGE: Status INVALID. Certificate request will be restarted.");
                    break;
                case VALID:
                    // return to caller, so that the caller can fetch the certificate
                    challengeProcessingResults
                            .add("   CHALLENGE: Status VALID. Certificate will be fetched.");
                    break;
                case PENDING:
                    challengeProcessingResults.add("   CHALLENGE: Status PENDING.");
                    // challengeProcessingResults.addAll(processChallenge(domain, challenge));
                    break;
                default:
                    throw new AcmeTpmException("Unrecognized challenge status: " + challenge.getStatus().toString());
            }
        }
        return challengeProcessingResults;

    }

    /**
     * Process an individual challenge
     * 
     * @param domain
     * @param challenge
     * @throws AcmeTpmException
     */
    private ArrayList<String> processChallenge(String domain, Challenge challenge) throws AcmeTpmException {
        ArrayList<String> challengeResponses = new ArrayList<>();
        challengeResponses.add("    CHALLENGE: Processing " + challenge.getType() + " challenge");
        switch (challenge.getType()) {
            case "http-01":
                challengeResponses.addAll(processHttpChallenge(domain, (Http01Challenge) challenge));
                break;
            // Can't process DNS challenges until proxy is completed.
            case "dns-01":
                // challengeResponses.add(processDnsChallenge(domain, (Dns01Challenge)
                // challenge));
                challengeResponses.add("     J/K we don't do that yet");
                break;
            default:
                challengeResponses
                        .add("     Challenge type " + challenge.getType() + " unrecognized or unimplemented.");
        }
        return challengeResponses;
    }

    /**
     * Process a pending HTTP challenge
     * 
     * @param challenge
     * @throws AcmeTpmException
     */
    private ArrayList<String> processHttpChallenge(String domain, Http01Challenge challenge) throws AcmeTpmException {
        ArrayList<String> responseStrings = new ArrayList<>();
        // If we got here, the status is pending and the type is HTTP, so we just need
        // to create the expected file.
        String token = challenge.getToken();
        String authorization = challenge.getAuthorization();

        Path authorizationResourcePath = Path.of("apacheConfig.getDocumentRootforHostname(domain)");
        ChallengePublisher.createAuthzFile(authorizationResourcePath, token, authorization);
        responseStrings.add("     Wrote token file to " + authorizationResourcePath.toString());

        try {
            challenge.trigger();
            responseStrings.add("     Sent notification to server that challenge was processed.");
        } catch (AcmeException e) {
            throw new AcmeTpmException("Error responding to challenge URL:" + e.getMessage());
        }

        return responseStrings;

    }

    /**
     * Process a DNS challenge, and add or update the dnsChallenge list
     * 
     * @param domain
     * @param dnsChallenge
     * @throws AcmeTpmException
     */
    // private String processDnsChallenge(String domain, Dns01Challenge
    // dnsChallenge) throws AcmeTpmException {
    // switch (dnsChallenge.getStatus()) {
    // case PENDING: // Server has not completed the authorization.
    // case PROCESSING: // Validation completed, system processing
    // case VALID: // Authorizations are successful. Finalize the order.
    // // TODO: Define DNS-01 AUTH CHALLENGE RESPONSE
    // return new String("Processed DNS Challenge");
    // case INVALID: // Authorizations Expired. Throw an error
    // throw new AcmeTpmException("Challenge processed, but invalid.");
    // default:
    // throw new AcmeTpmException(
    // "Unrecognized challenge status: " + dnsChallenge.getStatus().toString()
    // );
    // }
    // }
}
