package gov.dot.faa.ang.idms.acmetpm.commands.mixins;

import module java.base;

import org.slf4j.LoggerFactory;

import gov.dot.faa.ang.idms.acmetpm.Main;

import org.slf4j.Logger;
import picocli.CommandLine;
import picocli.CommandLine.Model.CommandSpec;
import picocli.CommandLine.Option;
import picocli.CommandLine.ParseResult;
import picocli.CommandLine.Spec;

import static picocli.CommandLine.Spec.Target.MIXEE;

/**
 * This is a mixin that adds a {@code --debug} option to a command.

 */
public class LoggingMixin {
    private Logger mixeeLogger;

    /**
     * This mixin is able to climb the command hierarchy because the
     * {@code @Spec(Target.MIXEE)}-annotated field gets a reference to the command where it is used.
     */
    private @Spec(MIXEE) CommandSpec mixee; // spec of the command where the @Mixin is used

    // Each subcommand that mixes in the LoggingMixin has its own instance of this class,
    // so there may be many LoggingMixin instances.
    // We want to store the verbosity value in a single, central place, so
    // we find the top-level command,
    // and store the verbosity level on our top-level command's LoggingMixin.
    //
    // In the main method, `LoggingMixin::executionStrategy` should be set as the execution strategy:
    // that will take the verbosity level that we stored in the top-level command's LoggingMixin
    // to configure Log4j2 before executing the command that the user specified.
    private static LoggingMixin getTopLevelCommandLoggingMixin(CommandSpec commandSpec) {
        return ((Main) commandSpec.root().userObject()).logger;
    }

    /**
     * Sets the specified verbosity on the LoggingMixin of the top-level command.
     * @param verbosity the new verbosity value
     */
    @Option(names = {"--debug"}, description = {"Set Log level to DEBUG"})
    public boolean debug = false;

    /**
     * Configures SLF4j based on the verbosity level of the top-level command's LoggingMixin,
     * before invoking the default execution strategy ({@link picocli.CommandLine.RunLast RunLast}) and returning the result.
     * <p>
     *   Example usage:
     * </p>
     * <pre>
     * public void main(String... args) {
     *     new CommandLine(new MyApp())
     *             .setExecutionStrategy(LoggingMixin::executionStrategy))
     *             .execute(args);
     * }
     * </pre>
     *
     * @param parseResult represents the result of parsing the command line
     * @return the exit code of executing the most specific subcommand
     */
    public static int executionStrategy(ParseResult parseResult) {
        getTopLevelCommandLoggingMixin(parseResult.commandSpec()).configureLoggers();
        return new CommandLine.RunLast().execute(parseResult);
    }

    /**
     * Configures the slf4j with the appropriate level:
     */
    private void configureLoggers() {
        Properties props = System.getProperties();
        props.put("org.slf4j.simpleLogger.showDateTime", true);
        props.put("org.slf4j.simpleLogger.dateTimeFormat", "yyyy-MM-dd'T'HH:mm:ss.SSS");
        
        if (getTopLevelCommandLoggingMixin(mixee).debug) {
            props.put("org.slf4j.simpleLogger.defaultLogLevel", "debug");
        }

        System.setProperties(props);

        Logger logger = LoggerFactory.getLogger(getTopLevelCommandLoggingMixin(mixee).getClass());
        logger.info("Log level set to " + (getTopLevelCommandLoggingMixin(mixee).debug ? "DEBUG" : "INFO"));
    }

    
    public LoggingMixin() {
        this.mixeeLogger = LoggerFactory.getLogger((mixee.root().userObject()).getClass());
    }

    public void debug(String message) {
        mixeeLogger.debug(message);
    }

    public void info(String message) {
        mixeeLogger.info(message);
    }

    public void error(String message) {
        mixeeLogger.error(message);
    }


}