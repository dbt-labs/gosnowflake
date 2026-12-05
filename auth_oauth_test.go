package gosnowflake

import (
	"context"
	"database/sql"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/oauth2"
)

func TestUnitOAuthAuthorizationCode(t *testing.T) {
	skipOnMac(t, "keychain requires password")
	roundTripper := newCountingRoundTripper(createTestNoRevocationTransport())
	httpClient := &http.Client{
		Transport: roundTripper,
	}
	cfg := &Config{
		User:                           "testUser",
		Role:                           "ANALYST",
		OauthClientID:                  "testClientId",
		OauthClientSecret:              "testClientSecret",
		OauthAuthorizationURL:          wiremock.baseURL() + "/oauth/authorize",
		OauthTokenRequestURL:           wiremock.baseURL() + "/oauth/token",
		OauthRedirectURI:               "http://localhost:1234/snowflake/oauth-redirect",
		Transporter:                    roundTripper,
		ClientStoreTemporaryCredential: ConfigBoolTrue,
		ExternalBrowserTimeout:         defaultExternalBrowserTimeout,
	}
	client, err := newOauthClient(context.WithValue(context.Background(), oauth2.HTTPClient, httpClient), cfg, &snowflakeConn{})
	assertNilF(t, err)
	accessTokenSpec := newOAuthAccessTokenSpec(wiremock.connectionConfig().OauthTokenRequestURL, wiremock.connectionConfig().User)
	refreshTokenSpec := newOAuthRefreshTokenSpec(wiremock.connectionConfig().OauthTokenRequestURL, wiremock.connectionConfig().User)

	t.Run("Success", func(t *testing.T) {
		lease, err := credentialsStorage.acquireLease()
		assertNilF(t, err)
		defer lease.Release()
		credentialsStorage.deleteCredential(lease, accessTokenSpec)
		credentialsStorage.deleteCredential(lease, refreshTokenSpec)
		wiremock.registerMappings(t, newWiremockMapping("auth/oauth2/authorization_code/successful_flow.json"))
		authCodeProvider := &nonInteractiveAuthorizationCodeProvider{t: t}
		client.authorizationCodeProviderFactory = func() authorizationCodeProvider {
			return authCodeProvider
		}
		token, err := client.authenticateByOAuthAuthorizationCode(lease)
		assertNilF(t, err)
		assertEqualE(t, token, "access-token-123")
		time.Sleep(100 * time.Millisecond)
		authCodeProvider.assertResponseBodyContains("OAuth authentication completed successfully.")
	})

	t.Run("Store access token in cache", func(t *testing.T) {
		skipOnMissingHome(t)
		roundTripper.reset()
		lease, err := credentialsStorage.acquireLease()
		assertNilF(t, err)
		defer lease.Release()
		credentialsStorage.deleteCredential(lease, accessTokenSpec)
		credentialsStorage.deleteCredential(lease, refreshTokenSpec)
		wiremock.registerMappings(t, newWiremockMapping("auth/oauth2/authorization_code/successful_flow.json"))
		authCodeProvider := &nonInteractiveAuthorizationCodeProvider{t: t}
		client.authorizationCodeProviderFactory = func() authorizationCodeProvider {
			return authCodeProvider
		}
		_, err = client.authenticateByOAuthAuthorizationCode(lease)
		assertNilF(t, err)
		cred, _ := credentialsStorage.getCredential(lease, accessTokenSpec)
		assertEqualE(t, cred, "access-token-123")
	})

	t.Run("Use cache for consecutive calls", func(t *testing.T) {
		skipOnMissingHome(t)
		roundTripper.reset()
		lease, err := credentialsStorage.acquireLease()
		assertNilF(t, err)
		defer lease.Release()
		credentialsStorage.setCredential(lease, accessTokenSpec, "access-token-123")
		wiremock.registerMappings(t, newWiremockMapping("auth/oauth2/authorization_code/successful_flow.json"))
		authCodeProvider := &nonInteractiveAuthorizationCodeProvider{t: t}
		for i := 0; i < 3; i++ {
			client, err := newOauthClient(context.WithValue(context.Background(), oauth2.HTTPClient, httpClient), cfg, &snowflakeConn{})
			assertNilF(t, err)
			client.authorizationCodeProviderFactory = func() authorizationCodeProvider {
				return authCodeProvider
			}
			_, err = client.authenticateByOAuthAuthorizationCode(lease)
			assertNilF(t, err)
		}
		assertEqualE(t, authCodeProvider.responseBody, "")
		assertEqualE(t, roundTripper.postReqCount[cfg.OauthTokenRequestURL], 0)
	})

	t.Run("InvalidState", func(t *testing.T) {
		lease, err := credentialsStorage.acquireLease()
		assertNilF(t, err)
		defer lease.Release()
		credentialsStorage.deleteCredential(lease, accessTokenSpec)
		credentialsStorage.deleteCredential(lease, refreshTokenSpec)
		wiremock.registerMappings(t, newWiremockMapping("auth/oauth2/authorization_code/successful_flow.json"))
		authCodeProvider := &nonInteractiveAuthorizationCodeProvider{
			tamperWithState: true,
			t:               t,
		}
		client.authorizationCodeProviderFactory = func() authorizationCodeProvider {
			return authCodeProvider
		}
		_, err = client.authenticateByOAuthAuthorizationCode(lease)
		assertEqualE(t, err.Error(), "invalid oauth state received")
		time.Sleep(100 * time.Millisecond)
		authCodeProvider.assertResponseBodyContains("invalid oauth state received")
	})

	t.Run("ErrorFromIdPWhileGettingCode", func(t *testing.T) {
		lease, err := credentialsStorage.acquireLease()
		assertNilF(t, err)
		defer lease.Release()
		credentialsStorage.deleteCredential(lease, accessTokenSpec)
		credentialsStorage.deleteCredential(lease, refreshTokenSpec)
		wiremock.registerMappings(t, newWiremockMapping("auth/oauth2/authorization_code/error_from_idp.json"))
		authCodeProvider := &nonInteractiveAuthorizationCodeProvider{t: t}
		client.authorizationCodeProviderFactory = func() authorizationCodeProvider {
			return authCodeProvider
		}
		_, err = client.authenticateByOAuthAuthorizationCode(lease)
		assertEqualE(t, err.Error(), "error while getting authentication from oauth: some error. Details: some error desc")
		time.Sleep(100 * time.Millisecond)
		authCodeProvider.assertResponseBodyContains("error while getting authentication from oauth: some error. Details: some error desc")
	})

	t.Run("ErrorFromProviderWhileGettingCode", func(t *testing.T) {
		lease, err := credentialsStorage.acquireLease()
		assertNilF(t, err)
		defer lease.Release()
		authCodeProvider := &nonInteractiveAuthorizationCodeProvider{
			triggerError: "test error",
		}
		client.authorizationCodeProviderFactory = func() authorizationCodeProvider {
			return authCodeProvider
		}
		_, err = client.authenticateByOAuthAuthorizationCode(lease)
		assertEqualE(t, err.Error(), "test error")
	})

	t.Run("InvalidCode", func(t *testing.T) {
		lease, err := credentialsStorage.acquireLease()
		assertNilF(t, err)
		defer lease.Release()
		credentialsStorage.deleteCredential(lease, accessTokenSpec)
		credentialsStorage.deleteCredential(lease, refreshTokenSpec)
		wiremock.registerMappings(t, newWiremockMapping("auth/oauth2/authorization_code/invalid_code.json"))
		authCodeProvider := &nonInteractiveAuthorizationCodeProvider{t: t}
		client.authorizationCodeProviderFactory = func() authorizationCodeProvider {
			return authCodeProvider
		}
		_, err = client.authenticateByOAuthAuthorizationCode(lease)
		assertNotNilE(t, err)
		assertEqualE(t, err.(*oauth2.RetrieveError).ErrorCode, "invalid_grant")
		assertEqualE(t, err.(*oauth2.RetrieveError).ErrorDescription, "The authorization code is invalid or has expired.")
		time.Sleep(100 * time.Millisecond)
		authCodeProvider.assertResponseBodyContains("invalid_grant")
	})

	t.Run("timeout", func(t *testing.T) {
		lease, err := credentialsStorage.acquireLease()
		assertNilF(t, err)
		defer lease.Release()
		credentialsStorage.deleteCredential(lease, accessTokenSpec)
		credentialsStorage.deleteCredential(lease, refreshTokenSpec)
		wiremock.registerMappings(t, newWiremockMapping("auth/oauth2/authorization_code/successful_flow.json"))
		client.cfg.ExternalBrowserTimeout = 2 * time.Second
		authCodeProvider := &nonInteractiveAuthorizationCodeProvider{
			sleepTime:    3 * time.Second,
			triggerError: "timed out",
			t:            t,
		}
		client.authorizationCodeProviderFactory = func() authorizationCodeProvider {
			return authCodeProvider
		}
		_, err = client.authenticateByOAuthAuthorizationCode(lease)
		assertNotNilE(t, err)
		assertStringContainsE(t, err.Error(), "timed out")
		time.Sleep(2 * time.Second) // awaiting timeout
	})
}

func TestUnitOAuthClientCredentials(t *testing.T) {
	skipOnMac(t, "keychain requires password")
	_ = GetLogger().SetLogLevel("warn")
	cacheTokenSpec := newOAuthAccessTokenSpec(wiremock.connectionConfig().OauthTokenRequestURL, wiremock.connectionConfig().User)
	crt := newCountingRoundTripper(SnowflakeTransport)
	httpClient := http.Client{
		Transport: crt,
	}
	cfgFactory := func() *Config {
		return &Config{
			User:                           "testUser",
			Role:                           "ANALYST",
			OauthClientID:                  "testClientId",
			OauthClientSecret:              "testClientSecret",
			OauthTokenRequestURL:           wiremock.baseURL() + "/oauth/token",
			Transporter:                    crt,
			ClientStoreTemporaryCredential: ConfigBoolTrue,
		}
	}
	client, err := newOauthClient(context.WithValue(context.Background(), oauth2.HTTPClient, httpClient), cfgFactory(), &snowflakeConn{})
	assertNilF(t, err)

	t.Run("success", func(t *testing.T) {
		lease, err := credentialsStorage.acquireLease()
		assertNilF(t, err)
		defer lease.Release()
		credentialsStorage.deleteCredential(lease, cacheTokenSpec)
		wiremock.registerMappings(t, newWiremockMapping("auth/oauth2/client_credentials/successful_flow.json"))
		token, err := client.authenticateByOAuthClientCredentials(lease)
		assertNilF(t, err)
		assertEqualE(t, token, "access-token-123")
	})

	t.Run("should store token in cache", func(t *testing.T) {
		skipOnMissingHome(t)

		lease, err := credentialsStorage.acquireLease()
		assertNilF(t, err)
		defer lease.Release()
		crt.reset()
		credentialsStorage.deleteCredential(lease, cacheTokenSpec)
		wiremock.registerMappings(t, newWiremockMapping("auth/oauth2/client_credentials/successful_flow.json"))
		token, err := client.authenticateByOAuthClientCredentials(lease)
		assertNilF(t, err)
		assertEqualE(t, token, "access-token-123")

		client, err := newOauthClient(context.Background(), cfgFactory(), &snowflakeConn{})
		assertNilF(t, err)
		token, err = client.authenticateByOAuthClientCredentials(lease)
		assertNilF(t, err)
		assertEqualE(t, token, "access-token-123")

		assertEqualE(t, crt.postReqCount[cfgFactory().OauthTokenRequestURL], 1)
	})

	t.Run("consecutive calls should take token from cache", func(t *testing.T) {
		skipOnMissingHome(t)
		lease, err := credentialsStorage.acquireLease()
		assertNilF(t, err)
		defer lease.Release()
		crt.reset()
		credentialsStorage.setCredential(lease, cacheTokenSpec, "access-token-123")
		for i := 0; i < 3; i++ {
			client, err := newOauthClient(context.Background(), cfgFactory(), &snowflakeConn{})
			assertNilF(t, err)
			token, err := client.authenticateByOAuthClientCredentials(lease)
			assertNilF(t, err)
			assertEqualE(t, token, "access-token-123")
		}
		assertEqualE(t, crt.postReqCount[cfgFactory().OauthTokenRequestURL], 0)
	})

	t.Run("disabling cache", func(t *testing.T) {
		skipOnMissingHome(t)
		lease, err := credentialsStorage.acquireLease()
		assertNilF(t, err)
		defer lease.Release()
		cfg := cfgFactory()
		cfg.ClientStoreTemporaryCredential = ConfigBoolFalse
		credentialsStorage.deleteCredential(lease, cacheTokenSpec)
		wiremock.registerMappings(t, newWiremockMapping("auth/oauth2/client_credentials/successful_flow.json"))
		client, err := newOauthClient(context.Background(), cfg, &snowflakeConn{})
		assertNilF(t, err)
		token, err := client.authenticateByOAuthClientCredentials(lease)
		assertNilF(t, err)
		assertEqualE(t, token, "access-token-123")

		client, err = newOauthClient(context.Background(), cfg, &snowflakeConn{})
		assertNilF(t, err)
		token, err = client.authenticateByOAuthClientCredentials(lease)
		assertNilF(t, err)
		assertEqualE(t, token, "access-token-123")

		assertEqualE(t, crt.postReqCount[cfg.OauthTokenRequestURL], 2)
	})

	t.Run("invalid_client", func(t *testing.T) {
		lease, err := credentialsStorage.acquireLease()
		assertNilF(t, err)
		defer lease.Release()
		credentialsStorage.deleteCredential(lease, cacheTokenSpec)
		wiremock.registerMappings(t, newWiremockMapping("auth/oauth2/client_credentials/invalid_client.json"))
		_, err = client.authenticateByOAuthClientCredentials(lease)
		assertNotNilF(t, err)
		oauth2Err := err.(*oauth2.RetrieveError)
		assertEqualE(t, oauth2Err.ErrorCode, "invalid_client")
		assertEqualE(t, oauth2Err.ErrorDescription, "The client secret supplied for a confidential client is invalid.")
	})
}

func TestAuthorizationCodeFlow(t *testing.T) {
	if runningOnGithubAction() && runningOnLinux() {
		t.Skip("Github blocks writing to file system")
	}
	skipOnMac(t, "keychain requires password")
	_ = GetLogger().SetLogLevel("warn")
	currentDefaultAuthorizationCodeProviderFactory := defaultAuthorizationCodeProviderFactory
	defer func() {
		defaultAuthorizationCodeProviderFactory = currentDefaultAuthorizationCodeProviderFactory
	}()
	defaultAuthorizationCodeProviderFactory = func() authorizationCodeProvider {
		return &nonInteractiveAuthorizationCodeProvider{
			t:  t,
			mu: sync.Mutex{},
		}
	}
	roundTripper := newCountingRoundTripper(createTestNoRevocationTransport())

	t.Run("successful flow", func(t *testing.T) {
		wiremock.registerMappings(t,
			newWiremockMapping("auth/oauth2/authorization_code/successful_flow.json"),
			newWiremockMapping("auth/oauth2/login_request.json"),
			newWiremockMapping("select1.json"))
		cfg := wiremock.connectionConfig()
		cfg.Role = "ANALYST"
		cfg.Authenticator = AuthTypeOAuthAuthorizationCode
		cfg.OauthRedirectURI = "http://localhost:1234/snowflake/oauth-redirect"
		cfg.Transporter = roundTripper
		oauthAccessTokenSpec := newOAuthAccessTokenSpec(cfg.OauthTokenRequestURL, cfg.User)
		oauthRefreshTokenSpec := newOAuthRefreshTokenSpec(cfg.OauthTokenRequestURL, cfg.User)
		// Release the lease before connecting: the connector needs to acquire its own to
		// cache the token and would otherwise wait for this one to expire.
		lease, err := credentialsStorage.acquireLease()
		assertNilF(t, err)
		credentialsStorage.deleteCredential(lease, oauthAccessTokenSpec)
		credentialsStorage.deleteCredential(lease, oauthRefreshTokenSpec)
		assertNilF(t, lease.Release())
		connector := NewConnector(SnowflakeDriver{}, *cfg)
		db := sql.OpenDB(connector)
		runSmokeQuery(t, db)
	})

	t.Run("successful flow with multiple threads", func(t *testing.T) {
		for _, singleAuthenticationPrompt := range []ConfigBool{ConfigBoolFalse, ConfigBoolTrue, configBoolNotSet} {
			t.Run("singleAuthenticationPrompt="+singleAuthenticationPrompt.String(), func(t *testing.T) {
				currentDefaultAuthorizationCodeProviderFactory := defaultAuthorizationCodeProviderFactory
				defer func() {
					defaultAuthorizationCodeProviderFactory = currentDefaultAuthorizationCodeProviderFactory
				}()
				defaultAuthorizationCodeProviderFactory = func() authorizationCodeProvider {
					return &nonInteractiveAuthorizationCodeProvider{
						t:         t,
						mu:        sync.Mutex{},
						sleepTime: 500 * time.Millisecond,
					}
				}
				roundTripper.reset()
				wiremock.registerMappings(t,
					newWiremockMapping("auth/oauth2/authorization_code/successful_flow.json"),
					newWiremockMapping("auth/oauth2/login_request.json"),
					newWiremockMapping("select1.json"),
					newWiremockMapping("close_session.json"))
				cfg := wiremock.connectionConfig()
				cfg.Role = "ANALYST"
				cfg.Authenticator = AuthTypeOAuthAuthorizationCode
				cfg.Transporter = roundTripper
				cfg.SingleAuthenticationPrompt = singleAuthenticationPrompt
				oauthAccessTokenSpec := newOAuthAccessTokenSpec(cfg.OauthTokenRequestURL, cfg.User)
				oauthRefreshTokenSpec := newOAuthRefreshTokenSpec(cfg.OauthTokenRequestURL, cfg.User)
				lease, err := credentialsStorage.acquireLease()
				assertNilF(t, err)
				credentialsStorage.deleteCredential(lease, oauthAccessTokenSpec)
				credentialsStorage.deleteCredential(lease, oauthRefreshTokenSpec)
				assertNilF(t, lease.Release())
				connector := NewConnector(SnowflakeDriver{}, *cfg)
				db := sql.OpenDB(connector)
				initPoolWithSize(t, db, 20)
				println(roundTripper.postReqCount[cfg.OauthTokenRequestURL])
				if singleAuthenticationPrompt == ConfigBoolFalse {
					assertTrueE(t, roundTripper.postReqCount[cfg.OauthTokenRequestURL] > 1)
				} else {
					assertEqualE(t, roundTripper.postReqCount[cfg.OauthTokenRequestURL], 1)
				}
			})
		}
	})

	t.Run("successful flow with single-use refresh token enabled", func(t *testing.T) {
		wiremock.registerMappings(t,
			newWiremockMapping("auth/oauth2/authorization_code/successful_flow_with_single_use_refresh_token.json"),
			newWiremockMapping("auth/oauth2/login_request.json"),
			newWiremockMapping("select1.json"))
		cfg := wiremock.connectionConfig()
		cfg.Role = "ANALYST"
		cfg.Authenticator = AuthTypeOAuthAuthorizationCode
		cfg.OauthRedirectURI = "http://localhost:1234/snowflake/oauth-redirect"
		cfg.Transporter = roundTripper
		cfg.EnableSingleUseRefreshTokens = true
		oauthAccessTokenSpec := newOAuthAccessTokenSpec(cfg.OauthTokenRequestURL, cfg.User)
		oauthRefreshTokenSpec := newOAuthRefreshTokenSpec(cfg.OauthTokenRequestURL, cfg.User)
		lease, err := credentialsStorage.acquireLease()
		assertNilF(t, err)
		credentialsStorage.deleteCredential(lease, oauthAccessTokenSpec)
		credentialsStorage.deleteCredential(lease, oauthRefreshTokenSpec)
		assertNilF(t, lease.Release())
		connector := NewConnector(SnowflakeDriver{}, *cfg)
		db := sql.OpenDB(connector)
		runSmokeQuery(t, db)
	})

	t.Run("should use cached access token", func(t *testing.T) {
		roundTripper.reset()

		wiremock.registerMappings(t,
			newWiremockMapping("auth/oauth2/authorization_code/successful_flow.json"),
			newWiremockMapping("auth/oauth2/login_request.json"),
			newWiremockMapping("select1.json"))
		cfg := wiremock.connectionConfig()
		cfg.Role = "ANALYST"
		cfg.Authenticator = AuthTypeOAuthAuthorizationCode
		cfg.OauthRedirectURI = "http://localhost:1234/snowflake/oauth-redirect"
		cfg.Transporter = roundTripper
		oauthAccessTokenSpec := newOAuthAccessTokenSpec(cfg.OauthTokenRequestURL, cfg.User)
		oauthRefreshTokenSpec := newOAuthRefreshTokenSpec(cfg.OauthTokenRequestURL, cfg.User)

		lease, err := credentialsStorage.acquireLease()
		assertNilF(t, err)
		credentialsStorage.deleteCredential(lease, oauthAccessTokenSpec)
		credentialsStorage.deleteCredential(lease, oauthRefreshTokenSpec)
		lease.Release()

		connector := NewConnector(SnowflakeDriver{}, *cfg)
		db := sql.OpenDB(connector)
		conn1, err := db.Conn(context.Background())
		assertNilF(t, err)
		defer conn1.Close()
		conn2, err := db.Conn(context.Background())
		assertNilF(t, err)
		defer conn2.Close()
		runSmokeQueryWithConn(t, conn1)
		runSmokeQueryWithConn(t, conn2)
		assertEqualE(t, roundTripper.postReqCount[cfg.OauthTokenRequestURL], 1)
	})

	t.Run("should update cache with new token when the old one expired if refresh token is missing", func(t *testing.T) {
		roundTripper.reset()
		wiremock.registerMappings(t,
			newWiremockMapping("auth/oauth2/login_request_with_expired_access_token.json"),
			newWiremockMapping("auth/oauth2/authorization_code/successful_flow.json"),
			newWiremockMapping("auth/oauth2/login_request.json"),
			newWiremockMapping("select1.json"))
		cfg := wiremock.connectionConfig()
		cfg.Role = "ANALYST"
		cfg.Authenticator = AuthTypeOAuthAuthorizationCode
		cfg.OauthRedirectURI = "http://localhost:1234/snowflake/oauth-redirect"
		cfg.Transporter = roundTripper
		oauthAccessTokenSpec := newOAuthAccessTokenSpec(cfg.OauthTokenRequestURL, cfg.User)
		oauthRefreshTokenSpec := newOAuthRefreshTokenSpec(cfg.OauthTokenRequestURL, cfg.User)

		lease, err := credentialsStorage.acquireLease()
		assertNilF(t, err)
		credentialsStorage.setCredential(lease, oauthAccessTokenSpec, "expired-token")
		credentialsStorage.deleteCredential(lease, oauthRefreshTokenSpec)
		lease.Release()

		connector := NewConnector(SnowflakeDriver{}, *cfg)
		db := sql.OpenDB(connector)
		runSmokeQuery(t, db)
		assertEqualE(t, roundTripper.postReqCount[cfg.OauthTokenRequestURL], 1)

		lease, err = credentialsStorage.acquireLease()
		assertNilF(t, err)
		defer lease.Release()
		cred, err := credentialsStorage.getCredential(lease, oauthAccessTokenSpec)
		assertNilF(t, err)
		assertEqualE(t, cred, "access-token-123")
	})

	t.Run("if access token is missing and refresh token is present, should run refresh token flow", func(t *testing.T) {
		roundTripper.reset()

		cfg := wiremock.connectionConfig()
		cfg.OauthScope = "session:role:ANALYST offline_access"
		cfg.Authenticator = AuthTypeOAuthAuthorizationCode
		cfg.OauthRedirectURI = "http://localhost:1234/snowflake/oauth-redirect"
		cfg.Transporter = roundTripper
		oauthAccessTokenSpec := newOAuthAccessTokenSpec(cfg.OauthTokenRequestURL, cfg.User)
		oauthRefreshTokenSpec := newOAuthRefreshTokenSpec(cfg.OauthTokenRequestURL, cfg.User)

		lease, err := credentialsStorage.acquireLease()
		assertNilF(t, err)
		credentialsStorage.deleteCredential(lease, oauthAccessTokenSpec)
		credentialsStorage.setCredential(lease, oauthRefreshTokenSpec, "refresh-token-123")
		defer lease.Release()

		wiremock.registerMappings(t, newWiremockMapping("auth/oauth2/login_request_with_expired_access_token.json"),
			newWiremockMapping("auth/oauth2/refresh_token/successful_flow.json"),
			newWiremockMapping("auth/oauth2/authorization_code/successful_flow.json"),
			newWiremockMapping("auth/oauth2/login_request.json"),
			newWiremockMapping("select1.json"))
		connector := NewConnector(SnowflakeDriver{}, *cfg)
		db := sql.OpenDB(connector)
		runSmokeQuery(t, db)
		assertEqualE(t, roundTripper.postReqCount[cfg.OauthTokenRequestURL], 1) // only refresh token

		lease, err = credentialsStorage.acquireLease()
		defer lease.Release()
		accessTok, err := credentialsStorage.getCredential(lease, oauthAccessTokenSpec)
		assertNilF(t, err)
		assertEqualE(t, accessTok, "access-token-123")
		refreshTok, err := credentialsStorage.getCredential(lease, oauthRefreshTokenSpec)
		assertNilF(t, err)
		assertEqualE(t, refreshTok, "refresh-token-123a")
	})

	t.Run("if access token is expired and refresh token is present, should run refresh token flow", func(t *testing.T) {
		roundTripper.reset()
		cfg := wiremock.connectionConfig()
		cfg.OauthScope = "session:role:ANALYST offline_access"
		cfg.Authenticator = AuthTypeOAuthAuthorizationCode
		cfg.OauthRedirectURI = "http://localhost:1234/snowflake/oauth-redirect"
		cfg.Transporter = roundTripper
		oauthAccessTokenSpec := newOAuthAccessTokenSpec(cfg.OauthTokenRequestURL, cfg.User)
		oauthRefreshTokenSpec := newOAuthRefreshTokenSpec(cfg.OauthTokenRequestURL, cfg.User)

		lease, err := credentialsStorage.acquireLease()
		assertNilF(t, err)
		credentialsStorage.setCredential(lease, oauthAccessTokenSpec, "expired-token")
		credentialsStorage.setCredential(lease, oauthRefreshTokenSpec, "refresh-token-123")
		defer lease.Release()

		wiremock.registerMappings(t, newWiremockMapping("auth/oauth2/login_request_with_expired_access_token.json"),
			newWiremockMapping("auth/oauth2/refresh_token/successful_flow.json"),
			newWiremockMapping("auth/oauth2/authorization_code/successful_flow.json"),
			newWiremockMapping("auth/oauth2/login_request.json"),
			newWiremockMapping("select1.json"))
		connector := NewConnector(SnowflakeDriver{}, *cfg)
		db := sql.OpenDB(connector)
		runSmokeQuery(t, db)
		assertEqualE(t, roundTripper.postReqCount[cfg.OauthTokenRequestURL], 1) // only refresh token

		lease, err = credentialsStorage.acquireLease()
		defer lease.Release()
		accessTok, _ := credentialsStorage.getCredential(lease, oauthAccessTokenSpec)
		assertEqualE(t, accessTok, "access-token-123")
		refreshTok, _ := credentialsStorage.getCredential(lease, oauthRefreshTokenSpec)
		assertEqualE(t, refreshTok, "refresh-token-123a")
	})

	t.Run("if new refresh token is not returned, should keep old one", func(t *testing.T) {
		roundTripper.reset()
		cfg := wiremock.connectionConfig()
		cfg.OauthScope = "session:role:ANALYST offline_access"
		cfg.Authenticator = AuthTypeOAuthAuthorizationCode
		cfg.OauthRedirectURI = "http://localhost:1234/snowflake/oauth-redirect"
		cfg.Transporter = roundTripper
		oauthAccessTokenSpec := newOAuthAccessTokenSpec(cfg.OauthTokenRequestURL, cfg.User)
		oauthRefreshTokenSpec := newOAuthRefreshTokenSpec(cfg.OauthTokenRequestURL, cfg.User)

		lease, err := credentialsStorage.acquireLease()
		assertNilF(t, err)
		credentialsStorage.setCredential(lease, oauthAccessTokenSpec, "expired-token")
		credentialsStorage.setCredential(lease, oauthRefreshTokenSpec, "refresh-token-123")
		lease.Release()

		wiremock.registerMappings(t, newWiremockMapping("auth/oauth2/login_request_with_expired_access_token.json"),
			newWiremockMapping("auth/oauth2/refresh_token/successful_flow_without_new_refresh_token.json"),
			newWiremockMapping("auth/oauth2/authorization_code/successful_flow.json"),
			newWiremockMapping("auth/oauth2/login_request.json"),
			newWiremockMapping("select1.json"))
		connector := NewConnector(SnowflakeDriver{}, *cfg)
		db := sql.OpenDB(connector)
		runSmokeQuery(t, db)
		assertEqualE(t, roundTripper.postReqCount[cfg.OauthTokenRequestURL], 1) // only refresh token

		lease, err = credentialsStorage.acquireLease()
		defer lease.Release()
		accessTok, _ := credentialsStorage.getCredential(lease, oauthAccessTokenSpec)
		assertEqualE(t, accessTok, "access-token-123")
		refreshTok, _ := credentialsStorage.getCredential(lease, oauthRefreshTokenSpec)
		assertEqualE(t, refreshTok, "refresh-token-123")
	})

	t.Run("if refreshing token failed, run normal flow", func(t *testing.T) {
		roundTripper.reset()
		cfg := wiremock.connectionConfig()
		cfg.OauthScope = "session:role:ANALYST offline_access"
		cfg.Authenticator = AuthTypeOAuthAuthorizationCode
		cfg.OauthRedirectURI = "http://localhost:1234/snowflake/oauth-redirect"
		cfg.Transporter = roundTripper
		oauthAccessTokenSpec := newOAuthAccessTokenSpec(cfg.OauthTokenRequestURL, cfg.User)
		oauthRefreshTokenSpec := newOAuthRefreshTokenSpec(cfg.OauthTokenRequestURL, cfg.User)

		lease, err := credentialsStorage.acquireLease()
		assertNilF(t, err)
		credentialsStorage.setCredential(lease, oauthAccessTokenSpec, "expired-token")
		credentialsStorage.setCredential(lease, oauthRefreshTokenSpec, "expired-refresh-token")
		defer lease.Release()

		wiremock.registerMappings(t, newWiremockMapping("auth/oauth2/login_request_with_expired_access_token.json"),
			newWiremockMapping("auth/oauth2/refresh_token/invalid_refresh_token.json"),
			newWiremockMapping("auth/oauth2/authorization_code/successful_flow_with_offline_access.json"),
			newWiremockMapping("auth/oauth2/login_request.json"),
			newWiremockMapping("select1.json"))
		connector := NewConnector(SnowflakeDriver{}, *cfg)
		db := sql.OpenDB(connector)
		runSmokeQuery(t, db)
		assertEqualE(t, roundTripper.postReqCount[cfg.OauthTokenRequestURL], 2) // only refresh token fails, then authorization code

		lease, err = credentialsStorage.acquireLease()
		assertNilF(t, err)
		defer lease.Release()
		accessTok, _ := credentialsStorage.getCredential(lease, oauthAccessTokenSpec)
		assertEqualE(t, accessTok, "access-token-123")
		refreshTok, _ := credentialsStorage.getCredential(lease, oauthRefreshTokenSpec)
		assertEqualE(t, refreshTok, "refresh-token-123")
	})

	t.Run("if secure storage is disabled, run normal flow", func(t *testing.T) {
		roundTripper.reset()
		cfg := wiremock.connectionConfig()
		cfg.OauthScope = "session:role:ANALYST offline_access"
		cfg.Authenticator = AuthTypeOAuthAuthorizationCode
		cfg.OauthRedirectURI = "http://localhost:1234/snowflake/oauth-redirect"
		cfg.Transporter = roundTripper
		cfg.ClientStoreTemporaryCredential = ConfigBoolFalse
		oauthAccessTokenSpec := newOAuthAccessTokenSpec(cfg.OauthTokenRequestURL, cfg.User)
		oauthRefreshTokenSpec := newOAuthRefreshTokenSpec(cfg.OauthTokenRequestURL, cfg.User)

		lease, err := credentialsStorage.acquireLease()
		assertNilF(t, err)
		credentialsStorage.setCredential(lease, oauthAccessTokenSpec, "old-access-token")
		credentialsStorage.setCredential(lease, oauthRefreshTokenSpec, "old-refresh-token")
		lease.Release()

		wiremock.registerMappings(t, newWiremockMapping("auth/oauth2/authorization_code/successful_flow_with_offline_access.json"),
			newWiremockMapping("auth/oauth2/login_request.json"),
			newWiremockMapping("select1.json"))
		connector := NewConnector(SnowflakeDriver{}, *cfg)
		db := sql.OpenDB(connector)
		runSmokeQuery(t, db)
		assertEqualE(t, roundTripper.postReqCount[cfg.OauthTokenRequestURL], 1) // only access token token

		lease, _ = credentialsStorage.acquireLease()
		defer lease.Release()
		accessTok, _ := credentialsStorage.getCredential(lease, oauthAccessTokenSpec)
		assertEqualE(t, accessTok, "old-access-token")
		refreshTok, _ := credentialsStorage.getCredential(lease, oauthRefreshTokenSpec)
		assertEqualE(t, refreshTok, "old-refresh-token")
	})
}

func TestClientCredentialsFlow(t *testing.T) {
	if runningOnGithubAction() && runningOnLinux() {
		t.Skip("Github blocks writing to file system")
	}
	_ = GetLogger().SetLogLevel("warn")
	currentDefaultAuthorizationCodeProviderFactory := defaultAuthorizationCodeProviderFactory
	defer func() {
		defaultAuthorizationCodeProviderFactory = currentDefaultAuthorizationCodeProviderFactory
	}()
	defaultAuthorizationCodeProviderFactory = func() authorizationCodeProvider {
		return &nonInteractiveAuthorizationCodeProvider{
			t:  t,
			mu: sync.Mutex{},
		}
	}
	roundTripper := newCountingRoundTripper(createTestNoRevocationTransport())

	cfg := wiremock.connectionConfig()
	cfg.Role = "ANALYST"
	cfg.Authenticator = AuthTypeOAuthClientCredentials
	cfg.Transporter = roundTripper

	oauthAccessTokenSpec := newOAuthAccessTokenSpec(cfg.OauthTokenRequestURL, cfg.User)
	oauthRefreshTokenSpec := newOAuthRefreshTokenSpec(cfg.OauthTokenRequestURL, cfg.User)

	t.Run("successful flow", func(t *testing.T) {
		lease, err := credentialsStorage.acquireLease()
		assertNilF(t, err)
		credentialsStorage.deleteCredential(lease, oauthAccessTokenSpec)
		lease.Release()

		wiremock.registerMappings(t,
			newWiremockMapping("auth/oauth2/client_credentials/successful_flow.json"),
			newWiremockMapping("auth/oauth2/login_request.json"),
			newWiremockMapping("select1.json"))
		connector := NewConnector(SnowflakeDriver{}, *cfg)
		db := sql.OpenDB(connector)
		runSmokeQuery(t, db)
	})

	t.Run("should use cached access token", func(t *testing.T) {
		roundTripper.reset()

		wiremock.registerMappings(t,
			newWiremockMapping("auth/oauth2/client_credentials/successful_flow.json"),
			newWiremockMapping("auth/oauth2/login_request.json"),
			newWiremockMapping("select1.json"))

		lease, err := credentialsStorage.acquireLease()
		assertNilF(t, err)
		credentialsStorage.deleteCredential(lease, oauthAccessTokenSpec)
		lease.Release()

		connector := NewConnector(SnowflakeDriver{}, *cfg)
		db := sql.OpenDB(connector)
		conn1, err := db.Conn(context.Background())
		assertNilF(t, err)
		defer conn1.Close()
		conn2, err := db.Conn(context.Background())
		assertNilF(t, err)
		defer conn2.Close()
		runSmokeQueryWithConn(t, conn1)
		runSmokeQueryWithConn(t, conn2)
		assertEqualE(t, roundTripper.postReqCount[cfg.OauthTokenRequestURL], 1)
	})

	t.Run("should update cache with new token when the old one expired", func(t *testing.T) {
		roundTripper.reset()

		wiremock.registerMappings(t,
			newWiremockMapping("auth/oauth2/login_request_with_expired_access_token.json"),
			newWiremockMapping("auth/oauth2/client_credentials/successful_flow.json"),
			newWiremockMapping("auth/oauth2/login_request.json"),
			newWiremockMapping("select1.json"))

		lease, err := credentialsStorage.acquireLease()
		assertNilF(t, err)
		credentialsStorage.setCredential(lease, oauthAccessTokenSpec, "expired-token")
		lease.Release()

		connector := NewConnector(SnowflakeDriver{}, *cfg)
		db := sql.OpenDB(connector)
		runSmokeQuery(t, db)
		assertEqualE(t, roundTripper.postReqCount[cfg.OauthTokenRequestURL], 1)

		lease, _ = credentialsStorage.acquireLease()
		defer lease.Release()
		accessTok, _ := credentialsStorage.getCredential(lease, oauthAccessTokenSpec)
		assertEqualE(t, accessTok, "access-token-123")
	})

	t.Run("should not use refresh token, but ask for fresh access token", func(t *testing.T) {
		roundTripper.reset()

		wiremock.registerMappings(t,
			newWiremockMapping("auth/oauth2/login_request_with_expired_access_token.json"),
			newWiremockMapping("auth/oauth2/client_credentials/successful_flow.json"),
			newWiremockMapping("auth/oauth2/login_request.json"),
			newWiremockMapping("select1.json"))

		lease, err := credentialsStorage.acquireLease()
		credentialsStorage.setCredential(lease, oauthAccessTokenSpec, "expired-token")
		credentialsStorage.setCredential(lease, oauthRefreshTokenSpec, "refresh-token-123")
		assertNilF(t, err)
		lease.Release()

		connector := NewConnector(SnowflakeDriver{}, *cfg)
		db := sql.OpenDB(connector)
		runSmokeQuery(t, db)
		assertEqualE(t, roundTripper.postReqCount[cfg.OauthTokenRequestURL], 1)

		lease, _ = credentialsStorage.acquireLease()
		defer lease.Release()
		accessTok, _ := credentialsStorage.getCredential(lease, oauthAccessTokenSpec)
		assertEqualE(t, accessTok, "access-token-123")
		refreshTok, _ := credentialsStorage.getCredential(lease, oauthRefreshTokenSpec)
		assertEqualE(t, refreshTok, "refresh-token-123")
	})

	t.Run("should not use access token if token cache is disabled", func(t *testing.T) {
		roundTripper.reset()

		wiremock.registerMappings(t,
			newWiremockMapping("auth/oauth2/login_request_with_expired_access_token.json"),
			newWiremockMapping("auth/oauth2/client_credentials/successful_flow.json"),
			newWiremockMapping("auth/oauth2/login_request.json"),
			newWiremockMapping("select1.json"))

		lease, err := credentialsStorage.acquireLease()
		assertNilF(t, err)
		credentialsStorage.setCredential(lease, oauthAccessTokenSpec, "access-token-123")
		lease.Release()

		cfg.ClientStoreTemporaryCredential = ConfigBoolFalse
		connector := NewConnector(SnowflakeDriver{}, *cfg)
		db := sql.OpenDB(connector)
		runSmokeQuery(t, db)
		assertEqualE(t, roundTripper.postReqCount[cfg.OauthTokenRequestURL], 1)

		lease, _ = credentialsStorage.acquireLease()
		defer lease.Release()
		accessTok, _ := credentialsStorage.getCredential(lease, oauthAccessTokenSpec)
		assertEqualE(t, accessTok, "access-token-123")
	})
}

func TestEligibleForDefaultClientCredentials(t *testing.T) {
	tests := []struct {
		name        string
		oauthClient *oauthClient
		expected    bool
	}{
		{
			name: "Client credentials not supplied and Snowflake as IdP",
			oauthClient: &oauthClient{
				cfg: &Config{
					Host:                  "example.snowflakecomputing.com",
					OauthClientID:         "",
					OauthClientSecret:     "",
					OauthAuthorizationURL: "https://example.snowflakecomputing.com/oauth/authorize",
					OauthTokenRequestURL:  "https://example.snowflakecomputing.com/oauth/token",
				},
			},
			expected: true,
		},
		{
			name: "Client credentials not supplied and empty URLs (defaults to Snowflake)",
			oauthClient: &oauthClient{
				cfg: &Config{
					Host:                  "example.snowflakecomputing.com",
					OauthClientID:         "",
					OauthClientSecret:     "",
					OauthAuthorizationURL: "",
					OauthTokenRequestURL:  "",
				},
			},
			expected: true,
		},
		{
			name: "Client credentials supplied",
			oauthClient: &oauthClient{
				cfg: &Config{
					Host:                  "example.snowflakecomputing.com",
					OauthClientID:         "testClientID",
					OauthClientSecret:     "testClientSecret",
					OauthAuthorizationURL: "https://example.snowflakecomputing.com/oauth/authorize",
					OauthTokenRequestURL:  "https://example.snowflakecomputing.com/oauth/token",
				},
			},
			expected: false,
		},
		{
			name: "Only client ID supplied",
			oauthClient: &oauthClient{
				cfg: &Config{
					Host:                  "example.snowflakecomputing.com",
					OauthClientID:         "testClientID",
					OauthClientSecret:     "",
					OauthAuthorizationURL: "https://example.snowflakecomputing.com/oauth/authorize",
					OauthTokenRequestURL:  "https://example.snowflakecomputing.com/oauth/token",
				},
			},
			expected: false,
		},
		{
			name: "Non-Snowflake IdP",
			oauthClient: &oauthClient{
				cfg: &Config{
					Host:                  "example.snowflakecomputing.com",
					OauthClientID:         "",
					OauthClientSecret:     "",
					OauthAuthorizationURL: "https://example.com/oauth/authorize",
					OauthTokenRequestURL:  "https://example.com/oauth/token",
				},
			},
			expected: false,
		},
	}

	_ = GetLogger().SetLogLevel("warn")
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			result := test.oauthClient.eligibleForDefaultClientCredentials()
			if result != test.expected {
				t.Errorf("expected %v, got %v", test.expected, result)
			}
		})
	}
}

type nonInteractiveAuthorizationCodeProvider struct {
	t               *testing.T
	tamperWithState bool
	triggerError    string
	responseBody    string
	mu              sync.Mutex
	sleepTime       time.Duration
}

func (provider *nonInteractiveAuthorizationCodeProvider) run(authorizationURL string) error {
	if provider.sleepTime != 0 {
		time.Sleep(provider.sleepTime)
		if provider.triggerError != "" {
			return errors.New(provider.triggerError)
		}
	}
	if provider.triggerError != "" {
		return errors.New(provider.triggerError)
	}
	go func() {
		resp, err := http.Get(authorizationURL)
		assertNilF(provider.t, err)
		assertEqualE(provider.t, resp.StatusCode, http.StatusOK)
		respBody, err := io.ReadAll(resp.Body)
		assertNilF(provider.t, err)
		provider.mu.Lock()
		defer provider.mu.Unlock()
		provider.responseBody = string(respBody)
	}()
	return nil
}

func (provider *nonInteractiveAuthorizationCodeProvider) createState() string {
	if provider.tamperWithState {
		return "invalidState"
	}
	return "testState"
}

func (provider *nonInteractiveAuthorizationCodeProvider) createCodeVerifier() string {
	return "testCodeVerifier"
}

func TestUnitOAuthDoubleCheckedLease(t *testing.T) {
	skipOnWindows(t, "file system permission is different")

	withTempFileStorage := func(t *testing.T) *fileBasedSecureStorageManager {
		t.Helper()
		credCacheDir, err := os.MkdirTemp("", "")
		assertNilF(t, err)
		t.Cleanup(func() { os.RemoveAll(credCacheDir) })
		override := overrideEnv(credCacheDirEnv, credCacheDir)
		t.Cleanup(override.rollback)
		ssm, err := newFileBasedSecureStorageManager()
		assertNilF(t, err)
		origStorage := credentialsStorage
		credentialsStorage = ssm
		t.Cleanup(func() { credentialsStorage = origStorage })
		return ssm
	}

	t.Run("authorization code cache miss aborts relaxed lease before running flow", func(t *testing.T) {
		ssm := withTempFileStorage(t)
		providerCalled := false
		cfg := &Config{
			User:                           "oauthUser",
			OauthClientID:                  "clientId",
			OauthClientSecret:              "clientSecret",
			OauthAuthorizationURL:          "http://127.0.0.1/authorize",
			OauthTokenRequestURL:           "http://127.0.0.1/token",
			OauthRedirectURI:               "http://127.0.0.1:1234/callback",
			ClientStoreTemporaryCredential: ConfigBoolTrue,
			ExternalBrowserTimeout:         time.Second,
		}
		client := &oauthClient{
			ctx:    context.Background(),
			cfg:    cfg,
			client: http.DefaultClient,
			authorizationCodeProviderFactory: func() authorizationCodeProvider {
				providerCalled = true
				return &nonInteractiveAuthorizationCodeProvider{t: t}
			},
		}

		lease := ssm.brokenLease()
		lease.RelaxedReadAllowed = true
		_, err := client.authenticateByOAuthAuthorizationCode(lease)
		assertNotNilF(t, err)
		var leaseErr *LeaseError
		assertTrueF(t, errors.As(err, &leaseErr), "expected LeaseError")
		assertEqualE(t, leaseErr.Code, ErrFailedToRenewLease)
		assertFalseE(t, providerCalled, "OAuth flow must not start under a relaxed lease")
	})

	t.Run("client credentials retries with acquired lease and caches token", func(t *testing.T) {
		ssm := withTempFileStorage(t)
		var tokenCalls atomic.Int32
		tokenSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			tokenCalls.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"access_token":"cc-access-token","token_type":"Bearer"}`))
		}))
		defer tokenSrv.Close()

		newConn := func() *snowflakeConn {
			sc := getDefaultSnowflakeConn()
			sc.ctx = context.Background()
			sc.cfg.User = "ccUser"
			sc.cfg.Authenticator = AuthTypeOAuthClientCredentials
			sc.cfg.OauthClientID = "clientId"
			sc.cfg.OauthClientSecret = "clientSecret"
			sc.cfg.OauthTokenRequestURL = tokenSrv.URL
			sc.cfg.ClientStoreTemporaryCredential = ConfigBoolTrue
			sc.rest = &snowflakeRestful{
				Protocol:      "https",
				Host:          "abc.com",
				Port:          443,
				TokenAccessor: getSimpleTokenAccessor(),
				FuncPostAuth: func(_ context.Context, _ *snowflakeRestful, _ *http.Client, _ *url.Values, _ map[string]string, bodyCreator bodyCreatorType, _ time.Duration) (*authResponse, error) {
					if _, err := bodyCreator(); err != nil {
						return nil, err
					}
					return &authResponse{
						Success: true,
						Data:    authResponseMain{Token: "sess-tok", MasterToken: "master-tok", SessionID: 1},
					}, nil
				},
			}
			return sc
		}

		// First auth: relaxed attempt fails with ErrFailedToRenewLease before hitting tokenSrv,
		// then authenticateWithConfig acquires a lease, fetches token once, and caches it.
		assertNilF(t, authenticateWithConfig(newConn()))
		assertEqualE(t, tokenCalls.Load(), int32(1))

		lease, err := ssm.acquireLease()
		assertNilF(t, err)
		cached, err := ssm.getCredential(lease, newOAuthAccessTokenSpec(tokenSrv.URL, "ccUser"))
		assertNilF(t, err)
		assertEqualE(t, cached, "cc-access-token")
		assertNilF(t, lease.Release())

		// Second auth: hits cache under relaxed lease with no additional token requests.
		assertNilF(t, authenticateWithConfig(newConn()))
		assertEqualE(t, tokenCalls.Load(), int32(1))
	})

	t.Run("refresh token flow retries with acquired lease and caches new access token", func(t *testing.T) {
		ssm := withTempFileStorage(t)
		var refreshCalls atomic.Int32
		tokenSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			refreshCalls.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"access_token":"refreshed-access-token","refresh_token":"rotated-refresh-token"}`))
		}))
		defer tokenSrv.Close()

		// Seed cache with refresh token only (no access token).
		lease, err := ssm.acquireLease()
		assertNilF(t, err)
		assertNilF(t, ssm.setCredential(lease, newOAuthRefreshTokenSpec(tokenSrv.URL, "refreshUser"), "initial-refresh-token"))
		assertNilF(t, lease.Release())

		sc := getDefaultSnowflakeConn()
		sc.ctx = context.Background()
		sc.cfg.User = "refreshUser"
		sc.cfg.Authenticator = AuthTypeOAuthAuthorizationCode
		sc.cfg.OauthClientID = "clientId"
		sc.cfg.OauthClientSecret = "clientSecret"
		sc.cfg.OauthTokenRequestURL = tokenSrv.URL
		sc.cfg.ClientStoreTemporaryCredential = ConfigBoolTrue
		sc.rest = &snowflakeRestful{
			Protocol:      "https",
			Host:          "abc.com",
			Port:          443,
			TokenAccessor: getSimpleTokenAccessor(),
			FuncPostAuth: func(_ context.Context, _ *snowflakeRestful, _ *http.Client, _ *url.Values, _ map[string]string, bodyCreator bodyCreatorType, _ time.Duration) (*authResponse, error) {
				if _, err := bodyCreator(); err != nil {
					return nil, err
				}
				return &authResponse{
					Success: true,
					Data:    authResponseMain{Token: "sess-tok", MasterToken: "master-tok", SessionID: 1},
				}, nil
			},
		}

		// Relaxed attempt hits ErrMissingAccessATokenButRefreshTokenPresent -> Case 2 deleteCredential
		// returns ErrFailedToRenewLease before refreshing -> outer loop acquires lease, refreshes once,
		// and caches both the new access token and rotated refresh token.
		assertNilF(t, authenticateWithConfig(sc))
		assertEqualE(t, refreshCalls.Load(), int32(1))

		lease, err = ssm.acquireLease()
		assertNilF(t, err)
		defer lease.Release()
		accessTok, err := ssm.getCredential(lease, newOAuthAccessTokenSpec(tokenSrv.URL, "refreshUser"))
		assertNilF(t, err)
		assertEqualE(t, accessTok, "refreshed-access-token")
		refreshTok, err := ssm.getCredential(lease, newOAuthRefreshTokenSpec(tokenSrv.URL, "refreshUser"))
		assertNilF(t, err)
		assertEqualE(t, refreshTok, "rotated-refresh-token")
	})
}

func (provider *nonInteractiveAuthorizationCodeProvider) assertResponseBodyContains(str string) {
	provider.mu.Lock()
	defer provider.mu.Unlock()
	assertStringContainsE(provider.t, provider.responseBody, str)
}
