package org.jboss.pnc.environmentdriver.exceptions.mappers;

import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.Response;
import jakarta.ws.rs.ext.ExceptionMapper;
import jakarta.ws.rs.ext.Provider;

import org.jboss.pnc.api.dto.ErrorResponse;
import org.jboss.pnc.common.log.LogSanitizer;
import org.jboss.pnc.environmentdriver.exceptions.InvalidToolsException;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

@Provider
public class InvalidToolsExceptionMapper implements ExceptionMapper<InvalidToolsException> {

    private static final Logger logger = LoggerFactory.getLogger(InvalidToolsExceptionMapper.class);

    @Override
    public Response toResponse(InvalidToolsException e) {
        logger.warn("Invalid tools in Environment attributes: {}", LogSanitizer.clean(e.getMessage()));

        Response.ResponseBuilder builder = Response.status(Response.Status.BAD_REQUEST.getStatusCode());
        builder.entity(new ErrorResponse(e)).type(MediaType.APPLICATION_JSON);

        return builder.build();
    }

}
