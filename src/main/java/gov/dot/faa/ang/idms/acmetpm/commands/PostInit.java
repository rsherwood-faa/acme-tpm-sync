package gov.dot.faa.ang.idms.acmetpm.commands;

import gov.dot.faa.ang.idms.acmetpm.AcmeTpm;

/**
 * This is a marker interface to indicate that a class relies on a fully
 * initialized AcmeTPM object. Membership is checked by a custom execution
 * strategy to determine whether to run AcmeTpm.initialize()
 * 
 * PostInit
 */
public interface PostInit {}
