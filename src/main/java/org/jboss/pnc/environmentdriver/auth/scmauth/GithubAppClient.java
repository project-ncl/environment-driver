package org.jboss.pnc.environmentdriver.auth.scmauth;

import java.io.IOException;
import java.util.Optional;

import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;

import org.eclipse.microprofile.config.inject.ConfigProperty;
import org.eclipse.microprofile.faulttolerance.Retry;
import org.jboss.pnc.environmentdriver.exceptions.GithubException;
import org.kohsuke.github.GHAppInstallationToken;

import io.quarkiverse.githubapp.GitHubClientProvider;

@ApplicationScoped
public class GithubAppClient {

    @ConfigProperty(name = "quarkus.github-app.installation-id", defaultValue = "0")
    long configInstallationID;

    @Inject
    GitHubClientProvider gitHubClientProvider;

    @Retry(maxRetries = 3, delay = 2000)
    public GHAppInstallationToken getToken(Optional<Long> installationID) throws GithubException {

        long id = installationID.orElse(configInstallationID);

        if (id == 0) {
            throw new GithubException("Installation ID is not set");
        }

        try {
            return gitHubClientProvider.getApplicationClient()
                    .getApp()
                    .getInstallationById(id)
                    .createToken()
                    .create();
        } catch (IOException e) {
            throw new GithubException("Failed to create token", e);
        }
    }
}
