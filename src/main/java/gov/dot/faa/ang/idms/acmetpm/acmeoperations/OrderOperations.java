package gov.dot.faa.ang.idms.acmetpm.acmeoperations;

import module java.base;

import org.shredzone.acme4j.Order;
import org.shredzone.acme4j.OrderBuilder;
import org.shredzone.acme4j.Account;
import org.shredzone.acme4j.Login;
import org.shredzone.acme4j.Session;
import org.shredzone.acme4j.Status;
import org.shredzone.acme4j.exception.AcmeException;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import gov.dot.faa.ang.idms.acmetpm.AcmeTpmException;
import gov.dot.faa.ang.idms.acmetpm.crypto.TpmProvider;

public class OrderOperations {
    Logger logger = LoggerFactory.getLogger(OrderOperations.class);

    /**
     * wraps the Acme4J getOrders() call to return a List instead of an iterator
     * @param acmeAccount
     * @return A List<Order> representing the orders associated with the account
     */
    public static List<Order> getOrders(Account acmeAccount) {
        ArrayList<Order> orderList = new ArrayList<>();
        acmeAccount.getOrders().forEachRemaining(orderList::add);
        return orderList;
    }

    /**
     * Takes a list of orders and filters only the orders in the "READY" status
     * @param orders
     * @return orders where order.getStatus() is Status.READY
     */
    public static List<Order> getReadyOrders(List<Order> orders) {
        return orders
            .stream()
            .filter(o -> o.getStatus().equals(Status.READY))
            .toList();
    }

    



    /**
     * Finalize an order
     * 
     * @param order
     * @return
     */
    private String finalizeOrder(Order order, TpmProvider tpmProvider) throws AcmeTpmException {
        byte[] domainCSR = null;
        String domain = null;

        // iterate through the identifiers and see if there is a match for a domain
        // under management - note we don't support multi-domain certs yet (TODO)
        for (var identifier : order.getIdentifiers()) {
            if (tpmProvider.hasAlias(identifier.getValue())) {
                // domainCSR = certUtility.getRequestForOrder(domain, tpmProvider.getKeyPair(identifier.getValue()));
            }
        }

        // If we didn't get a match, throw an exception.
        if (domainCSR == null || domain == null) { // redundant checks, but they satisfy the linter.
            throw new AcmeTpmException("Could not find a managed domain associated with the order " + order.toString());
        }

        // Otherwise, attempt to finalize the order.
        try {
            order.execute(domainCSR);
            return ("Finalized order for domain " + domain);
        } catch (AcmeException e) {
            throw new AcmeTpmException("Unable to place order for " + order.toString());
        }

    }
}
