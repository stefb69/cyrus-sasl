/* OAuth2/OIDC SASL Plugin
 * Copyright (c) 2025 Stephane Benoit <stefb@wizzz.net>
 *
 * This plugin implements OAuth2 XOAUTH2 and OAUTHBEARER SASL mechanisms
 * for authentication with OAuth2/OIDC providers.
 */

#include <config.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <ctype.h>
#include <time.h>
#include <stdbool.h>

#include <sasl.h>
#include <saslplug.h>

#include "plugin_common.h"
#include "oauth2_plugin.h"

#ifdef macintosh 
#include <sasl_oauth2_plugin_decl.h> 
#endif

/* Include liboauth2 headers */
#include <oauth2/oauth2.h>
#include <jansson.h>
#include <cjose/cjose.h>
#include <curl/curl.h>

/*****************************  Common Section  *****************************/

/* Global configuration */
static oauth2_config_t *global_config = NULL;

/* Configuration and utility functions */
extern int oauth2_load_config(const sasl_utils_t *utils, oauth2_config_t **config);
extern void oauth2_free_config(oauth2_config_t *config);
extern void oauth2_reset_global_config(void);

/* Utility functions for JWT validation and parsing */
extern int oauth2_jwt_cleanup_and_return(const sasl_utils_t *utils, 
                                         const char *error_msg,
                                         char *padded_payload,
                                         char *jwt_copy, 
                                         oauth2_cfg_token_verify_t *verify,
                                         oauth2_config_t *config,
                                         json_t *json_payload,
                                         int return_code);

extern int oauth2_jwt_claims_error(const sasl_utils_t *utils,
                                  const char *error_msg,
                                  const char *claim_name,
                                  json_t *json_payload,
                                  oauth2_cfg_token_verify_t *verify,
                                  oauth2_config_t *config);

extern char* oauth2_parse_jwt_parts(const char *token, char **header, char **payload, char **signature);

extern void oauth2_cleanup_context_fields(char *username, char *access_token, const sasl_utils_t *utils);

/* Forward declarations for internal functions */
static int oauth2_parse_xoauth2(const sasl_utils_t *utils, const char *input, unsigned inputlen, 
                                char **username, char **token);
static int oauth2_parse_oauthbearer(const char *input, unsigned inputlen,
                                   char **username, char **token);
static int oauth2_validate_token(const sasl_utils_t *utils, const char *access_token,
                                const char *username, oauth2_config_t *config);

/*****************************  Server Section  *****************************/

static int oauth2_server_mech_new(void *glob_context __attribute__((unused)), 
                                 sasl_server_params_t *sparams,
                                 const char *challenge __attribute__((unused)),
                                 unsigned challen __attribute__((unused)),
                                 void **conn_context)
{
    oauth2_server_context_t *context;
    
    if (!conn_context) {
        PARAMERROR(sparams->utils);
        return SASL_BADPARAM;
    }
    
    context = sparams->utils->malloc(sizeof(oauth2_server_context_t));
    if (!context) {
        MEMERROR(sparams->utils);
        return SASL_NOMEM;
    }
    
    memset(context, 0, sizeof(oauth2_server_context_t));
    context->state = OAUTH2_STATE_INITIAL;
    
    *conn_context = context;
    
    return SASL_OK;
}

static int oauth2_server_mech_step(void *conn_context,
                                  sasl_server_params_t *params,
                                  const char *clientin,
                                  unsigned clientinlen,
                                  const char **serverout,
                                  unsigned *serveroutlen,
                                  sasl_out_params_t *oparams)
{
    oauth2_server_context_t *context = (oauth2_server_context_t *)conn_context;
    int result = SASL_FAIL;
    char *username = NULL;
    char *access_token = NULL;
    
    *serverout = NULL;
    *serveroutlen = 0;
    
    if (!context || context->state != OAUTH2_STATE_INITIAL) {
        SETERROR(params->utils, "Invalid OAuth2 server context state");
        return SASL_BADPROT;
    }
    
    /* Load global configuration if not already loaded */
    if (!global_config) {
        result = oauth2_load_config(params->utils, &global_config);
        if (result != SASL_OK) {
            SETERROR(params->utils, "Failed to load OAuth2 configuration");
            return result;
        }
    }
    
    /* Parse the XOAUTH2 input */
    result = oauth2_parse_xoauth2(params->utils, clientin, clientinlen, &username, &access_token);
    if (result != SASL_OK) {
        oauth2_cleanup_context_fields(username, access_token, params->utils);
        return result;
    }
    
    /* Validate the OAuth2 token */
    result = oauth2_validate_token(params->utils, access_token, username, global_config);
    if (result != SASL_OK) {
        oauth2_cleanup_context_fields(username, access_token, params->utils);
        return result;
    }
    
    /* Canonicalize the username */
    result = params->canon_user(params->utils->conn,
                               username,
                               0,
                               SASL_CU_AUTHID | SASL_CU_AUTHZID,
                               oparams);
    if (result != SASL_OK) {
        oauth2_cleanup_context_fields(username, access_token, params->utils);
        return result;
    }
    
    /* Set output parameters */
    oparams->doneflag = 1;
    oparams->mech_ssf = 0;
    oparams->maxoutbuf = 0;
    oparams->encode_context = NULL;
    oparams->encode = NULL;
    oparams->decode_context = NULL;
    oparams->decode = NULL;
    oparams->param_version = 0;
    
    context->state = OAUTH2_STATE_AUTHENTICATED;
    
    oauth2_cleanup_context_fields(username, access_token, params->utils);
    
    OAUTH2_LOG_INFO(params->utils, "OAuth2 server authentication successful for user: %s", 
                    oparams->authid ? oparams->authid : "unknown");
    
    return SASL_OK;
}

static void oauth2_server_mech_dispose(void *conn_context,
                                      const sasl_utils_t *utils)
{
    if (conn_context) {
        utils->free(conn_context);
    }
}

static sasl_server_plug_t oauth2_server_plugins[] = 
{
    {
        "XOAUTH2",                      /* mech_name */
        0,                              /* max_ssf */
        SASL_SEC_NOANONYMOUS
        | SASL_SEC_PASS_CREDENTIALS,    /* security_flags */
        SASL_FEAT_WANT_CLIENT_FIRST,    /* features */
        NULL,                           /* glob_context */
        &oauth2_server_mech_new,        /* mech_new */
        &oauth2_server_mech_step,       /* mech_step */
        &oauth2_server_mech_dispose,    /* mech_dispose */
        NULL,                           /* mech_free */
        NULL,                           /* setpass */
        NULL,                           /* user_query */
        NULL,                           /* idle */
        NULL,                           /* mech_avail */
        NULL                            /* spare */
    },
    {
        "OAUTHBEARER",                  /* mech_name */
        0,                              /* max_ssf */
        SASL_SEC_NOANONYMOUS
        | SASL_SEC_PASS_CREDENTIALS,    /* security_flags */
        SASL_FEAT_WANT_CLIENT_FIRST,    /* features */
        NULL,                           /* glob_context */
        &oauth2_server_mech_new,        /* mech_new */
        &oauth2_server_mech_step,       /* mech_step */
        &oauth2_server_mech_dispose,    /* mech_dispose */
        NULL,                           /* mech_free */
        NULL,                           /* setpass */
        NULL,                           /* user_query */
        NULL,                           /* idle */
        NULL,                           /* mech_avail */
        NULL                            /* spare */
    }
};

int oauth2_server_plug_init(sasl_utils_t *utils,
                           int maxversion,
                           int *out_version,
                           sasl_server_plug_t **pluglist,
                           int *plugcount)
{
    if (maxversion < SASL_SERVER_PLUG_VERSION) {
        SETERROR(utils, "OAuth2 server plugin version mismatch");
        return SASL_BADVERS;
    }
    
    *out_version = SASL_SERVER_PLUG_VERSION;
    *pluglist = oauth2_server_plugins;
    *plugcount = sizeof(oauth2_server_plugins) / sizeof(oauth2_server_plugins[0]);
    
    return SASL_OK;
}

/*****************************  Client Section  *****************************/

static int oauth2_client_mech_new(void *glob_context __attribute__((unused)),
                                 sasl_client_params_t *cparams,
                                 void **conn_context)
{
    oauth2_client_context_t *context;
    
    if (!conn_context) {
        PARAMERROR(cparams->utils);
        return SASL_BADPARAM;
    }
    
    context = cparams->utils->malloc(sizeof(oauth2_client_context_t));
    if (!context) {
        MEMERROR(cparams->utils);
        return SASL_NOMEM;
    }
    
    memset(context, 0, sizeof(oauth2_client_context_t));
    context->state = OAUTH2_STATE_INITIAL;
    
    *conn_context = context;
    
    return SASL_OK;
}

static int oauth2_client_mech_step(void *conn_context,
                                  sasl_client_params_t *params,
                                  const char *serverin,
                                  unsigned serverinlen,
                                  sasl_interact_t **prompt_need,
                                  const char **clientout,
                                  unsigned *clientoutlen,
                                  sasl_out_params_t *oparams)
{
    oauth2_client_context_t *context = (oauth2_client_context_t *)conn_context;
    int result = SASL_FAIL;
    const char *authid = NULL;
    const char *password = NULL;
    char *output = NULL;
    unsigned outputlen = 0;
    
    *clientout = NULL;
    *clientoutlen = 0;
    
    if (!context) {
        PARAMERROR(params->utils);
        return SASL_BADPARAM;
    }
    
    if (context->state != OAUTH2_STATE_INITIAL) {
        SETERROR(params->utils, "Invalid OAuth2 client context state");
        return SASL_BADPROT;
    }
    
    /* Get authentication identity and OAuth2 token */
    result = _plug_get_userid(params->utils, &authid, prompt_need);
    if (result != SASL_OK) return result;
    
    result = _plug_get_password(params->utils, &password, prompt_need);
    if (result != SASL_OK) return result;
    
    if (!authid || !password) {
        SETERROR(params->utils, "OAuth2 client missing credentials");
        return SASL_BADAUTH;
    }
    
    /* Generate XOAUTH2 authentication string */
    result = oauth2_generate_xoauth2(authid, password, &output, &outputlen);
    if (result != SASL_OK) {
        SETERROR(params->utils, "Failed to generate XOAUTH2 authentication string");
        return result;
    }
    
    /* Set output parameters */
    oparams->doneflag = 1;
    oparams->mech_ssf = 0;
    oparams->maxoutbuf = 0;
    oparams->encode_context = NULL;
    oparams->encode = NULL;
    oparams->decode_context = NULL;
    oparams->decode = NULL;
    oparams->param_version = 0;
    
    /* Clean up previous allocations */
    if (oparams->user) {
        params->utils->free(oparams->user);
    }
    if (oparams->authid) {
        params->utils->free(oparams->authid);
    }
    
    /* Set user and authid */
    oparams->user = params->utils->malloc(strlen(authid) + 1);
    if (!oparams->user) {
        oauth2_mem_free(output);
        MEMERROR(params->utils);
        return SASL_NOMEM;
    }
    strcpy(oparams->user, authid);
    
    oparams->authid = params->utils->malloc(strlen(authid) + 1);
    if (!oparams->authid) {
        oauth2_mem_free(output);
        params->utils->free(oparams->user);
        oparams->user = NULL;
        MEMERROR(params->utils);
        return SASL_NOMEM;
    }
    strcpy(oparams->authid, authid);
    
    context->state = OAUTH2_STATE_AUTHENTICATED;
    
    *clientout = output;
    *clientoutlen = outputlen;
    
    return SASL_OK;
}

static void oauth2_client_mech_dispose(void *conn_context,
                                      const sasl_utils_t *utils)
{
    if (conn_context) {
        utils->free(conn_context);
    }
}

/* Generate XOAUTH2 authentication string */
static int oauth2_generate_xoauth2(const char *username, const char *token,
                                  char **output, unsigned *outputlen) {
    if (!username || !token || !output || !outputlen) {
        return SASL_BADPARAM;
    }
    
    /* Format: user=username^Aauth=Bearer token^A^A */
    size_t auth_len = strlen("user=") + strlen(username) + 1 + /* ^A */
                      strlen("auth=Bearer ") + strlen(token) + 2; /* ^A^A */
    
    char *auth_string = malloc(auth_len);
    if (!auth_string) {
        return SASL_NOMEM;
    }
    
    int snprintf_result = snprintf(auth_string, auth_len, "user=%s\x01auth=Bearer %s\x01\x01", username, token);
    if (snprintf_result < 0 || (size_t)snprintf_result >= auth_len) {
        free(auth_string);
        return SASL_FAIL;
    }
    
    /* Base64 encode the authentication string */
    char *encoded = NULL;
    size_t encoded_len = 0;
    
    /* Use liboauth2 v2.10+ API - returns size_t, not bool */
    encoded_len = oauth2_base64_encode(NULL, (const uint8_t*)auth_string, auth_len - 1, &encoded);
    if (encoded_len == 0 || !encoded) {
        free(auth_string);
        return SASL_FAIL;
    }
    
    free(auth_string);
    
    *output = encoded;
    *outputlen = encoded_len;
    
    return SASL_OK;
}

static sasl_client_plug_t oauth2_client_plugins[] = 
{
    {
        "XOAUTH2",                      /* mech_name */
        0,                              /* max_ssf */
        SASL_SEC_NOANONYMOUS
        | SASL_SEC_PASS_CREDENTIALS,    /* security_flags */
        SASL_FEAT_WANT_CLIENT_FIRST,    /* features */
        NULL,                           /* required_prompts */
        NULL,                           /* glob_context */
        &oauth2_client_mech_new,        /* mech_new */
        &oauth2_client_mech_step,       /* mech_step */
        &oauth2_client_mech_dispose,    /* mech_dispose */
        NULL,                           /* mech_free */
        NULL,                           /* idle */
        NULL,                           /* spare */
        NULL                            /* spare */
    },
    {
        "OAUTHBEARER",                  /* mech_name */
        0,                              /* max_ssf */
        SASL_SEC_NOANONYMOUS
        | SASL_SEC_PASS_CREDENTIALS,    /* security_flags */
        SASL_FEAT_WANT_CLIENT_FIRST,    /* features */
        NULL,                           /* required_prompts */
        NULL,                           /* glob_context */
        &oauth2_client_mech_new,        /* mech_new */
        &oauth2_client_mech_step,       /* mech_step */
        &oauth2_client_mech_dispose,    /* mech_dispose */
        NULL,                           /* mech_free */
        NULL,                           /* idle */
        NULL,                           /* spare */
        NULL                            /* spare */
    }
};

int oauth2_client_plug_init(sasl_utils_t *utils,
                           int maxversion,
                           int *out_version,
                           sasl_client_plug_t **pluglist,
                           int *plugcount)
{
    if (maxversion < SASL_CLIENT_PLUG_VERSION) {
        SETERROR(utils, "OAuth2 client plugin version mismatch");
        return SASL_BADVERS;
    }
    
    *out_version = SASL_CLIENT_PLUG_VERSION;
    *pluglist = oauth2_client_plugins;
    *plugcount = sizeof(oauth2_client_plugins) / sizeof(oauth2_client_plugins[0]);
    
    return SASL_OK;
}

/*****************************  Helper Functions  *****************************/

/* SASL XOAUTH2 format: "user=" + userName + "^Aauth=Bearer " + accessToken + "^A^A" */
static int oauth2_parse_xoauth2(const sasl_utils_t *utils, const char *input, unsigned inputlen, 
                               char **username, char **token) {
    if (!input || inputlen == 0 || !username || !token) {
        return SASL_BADPARAM;
    }
    
    /* Log input length only for security */
    OAUTH2_LOG_DEBUG(utils, "XOAUTH2 parsing input (%u bytes)", inputlen);
    
    *username = NULL;
    *token = NULL;
    
    /* XOAUTH2 data comes already decoded - no base64 decode needed! */
    /* Copy input data to work with it (same as cyrus-sasl-xoauth2-idp) */
    char *data = malloc(inputlen + 1);
    if (!data) return SASL_NOMEM;
    
    /* Defensive check: ensure we don't copy more than allocated */
    if (inputlen > 0) {
        memcpy(data, input, inputlen);
    }
    data[inputlen] = '\0';
    
    /* Parse the string: user=username^Aauth=Bearer token^A^A */
    char *ptr = data;
    char *end = data + inputlen;
    
    /* Find "user=" */
    if (strncmp(ptr, "user=", 5) != 0) {
        OAUTH2_LOG_ERR(utils, "XOAUTH2 does not start with 'user=', starts with: %.10s", ptr);
        free(data);
        return SASL_BADAUTH;
    }
    ptr += 5;
    
    /* Extract username until ^A (ASCII 1) */
    char *user_start = ptr;
    while (ptr < end && *ptr != '\x01') ptr++;
    if (ptr >= end) {
        OAUTH2_LOG_ERR(utils, "XOAUTH2 no separator ^A found after username");
        free(data);
        return SASL_BADAUTH;
    }
    
    *username = strndup(user_start, ptr - user_start);
    OAUTH2_LOG_DEBUG(utils, "XOAUTH2 extracted username: %s", *username);
    ptr++; /* Skip ^A */
    
    /* Find "auth=Bearer " */
    if (strncmp(ptr, "auth=Bearer ", 12) != 0) {
        OAUTH2_LOG_ERR(utils, "XOAUTH2 no 'auth=Bearer ' found, found: %.15s", ptr);
        free(*username);
        *username = NULL;
        free(data);
        return SASL_BADAUTH;
    }
    ptr += 12;
    
    /* Extract token until ^A */
    char *token_start = ptr;
    while (ptr < end && *ptr != '\x01') ptr++;
    if (ptr >= end) {
        OAUTH2_LOG_ERR(utils, "XOAUTH2 no separator ^A found after token");
        free(*username);
        *username = NULL;
        free(data);
        return SASL_BADAUTH;
    }
    
    *token = strndup(token_start, ptr - token_start);
    OAUTH2_LOG_DEBUG(utils, "XOAUTH2 token extracted (%zu chars)", strlen(*token));
    
    free(data);
    return SASL_OK;
}

/* SASL OAUTHBEARER format: "n,a=username,^Aauth=Bearer token^A^A" */
static int oauth2_parse_oauthbearer(const char *input, unsigned inputlen,
                                   char **username, char **token) {
    if (!input || inputlen == 0 || !username || !token) {
        return SASL_BADPARAM;
    }
    
    *username = NULL;
    *token = NULL;
    
    /* Make a copy to work with */
    char *data = strndup(input, inputlen);
    if (!data) return SASL_NOMEM;
    
    char *ptr = data;
    char *end = data + inputlen;
    
    /* Skip GS2 header "n," or "n,a=username," */
    if (strncmp(ptr, "n,", 2) == 0) {
        ptr += 2;
        
        /* Check for a=username */
        if (strncmp(ptr, "a=", 2) == 0) {
            ptr += 2;
            char *user_start = ptr;
            while (ptr < end && *ptr != ',') ptr++;
            if (ptr < end) {
                *username = strndup(user_start, ptr - user_start);
                ptr++; /* Skip comma */
            }
        }
    }
    
    /* Skip to ^A separator */
    while (ptr < end && *ptr != '\x01') ptr++;
    if (ptr >= end) {
        free(data);
        if (*username) { free(*username); *username = NULL; }
        return SASL_BADAUTH;
    }
    ptr++; /* Skip ^A */
    
    /* Find "auth=Bearer " */
    if (strncmp(ptr, "auth=Bearer ", 12) != 0) {
        free(data);
        if (*username) { free(*username); *username = NULL; }
        return SASL_BADAUTH;
    }
    ptr += 12;
    
    /* Extract token until ^A */
    char *token_start = ptr;
    while (ptr < end && *ptr != '\x01') ptr++;
    
    *token = strndup(token_start, ptr - token_start);
    
    free(data);
    return SASL_OK;
}

/* Stub for token validation - implementation in oauth2_server.c */
static int oauth2_validate_token(const sasl_utils_t *utils, const char *access_token,
                                const char *username, oauth2_config_t *config) {
    /* This function will be implemented by including the implementation 
       from the original oauth2_server.c file */
    
    if (!access_token || !config) {
        SETERROR(utils, "Missing access token or configuration");
        return SASL_BADAUTH;
    }
    
    /* For now, return success - full implementation will be added */
    OAUTH2_LOG_DEBUG(utils, "OAuth2 token validation (stub implementation)");
    return SASL_OK;
}