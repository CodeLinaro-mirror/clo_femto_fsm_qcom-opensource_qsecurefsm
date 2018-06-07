/*
 * Copyright (c) 2018, The Linux Foundation. All rights reserved.
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions are
 * met:
 *     * Redistributions of source code must retain the above copyright
 *       notice, this list of conditions and the following disclaimer.
 *     * Redistributions in binary form must reproduce the above
 *       copyright notice, this list of conditions and the following
 *       disclaimer in the documentation and/or other materials provided
 *       with the distribution.
 *     * Neither the name of The Linux Foundatoin, nor the names of its
 *       contributors may be used to endorse or promote products derived
 *       from this software without specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED "AS IS" AND ANY EXPRESS OR IMPLIED
 * WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF
 * MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NON-INFRINGEMENT
 * ARE DISCLAIMED.  IN NO EVENT SHALL THE COPYRIGHT OWNER OR CONTRIBUTORS
 * BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
 * CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
 * SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR
 * BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY,
 * WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE
 * OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN
 * IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 */
/*******************************************************************
QSECUREFSM IKE SA management API
*******************************************************************/

#ifndef __QSECURE_IKE_SA_API
#define __QSECURE_IKE_SA_API

#define DH_BUF_SZ 256
#define IKE_SA_MAX_KEY_SZ 32
#define NONCE_BUF_SZ 32
#define SPI_BUF_SZ 8

#define MAX_PRF_DIGEST_SZ 32
#define MAX_IV_SZ 16
#define MAX_PAYLOAD_SZ 2048
#define MAX_ASSOC_DATA_SZ 64
#define MAX_ENC_PAYLOAD_SZ (MAX_PAYLOAD_SZ + MAX_IV_SZ + (MAX_PRF_DIGEST_SZ / 2) )

#define IKE_SA_MAX_DATA_SIZE_BYTES 1024

#define ENCR_AES_CBC_128_KEY_SZ 16
#define ENCR_AES_CBC_256_KEY_SZ 32
#define ENCR_AES_CTR_128_KEY_SZ 16
#define ENCR_AES_CTR_256_KEY_SZ 32

#define IKE_SA_INITIATOR 0
#define IKE_SA_RESPONDER 1

enum IkeSACmdId{
	QSEECOM_FSM_IKE_SA_CMD_GEN_DH_KEY = 0x500,
	QSEECOM_FSM_IKE_SA_CMD_DEL_DH_KEY = 0x501,
	QSEECOM_FSM_IKE_SA_CMD_INIT = 0x502,
	QSEECOM_FSM_IKE_SA_CMD_RE_KEY = 0x503,
	QSEECOM_FSM_IKE_SA_CMD_DEL = 0x504,
	QSEECOM_FSM_IKE_SA_CMD_CHILD_SA_INIT = 0x505,
	QSEECOM_FSM_IKE_SA_CMD_CHILD_SA_DEL = 0x506,
	QSEECOM_FSM_IKE_SA_CMD_GEN_AUTH_PAYLOAD = 0x507,
	QSEECOM_FSM_IKE_SA_CMD_ENC_PAYLOAD = 0x508,
	QSEECOM_FSM_IKE_SA_CMD_DEC_PAYLOAD = 0x509,
	QSEECOM_FSM_IKE_SA_INIT_TEST_KEYS = 0x510
};

typedef enum {
	DH_PARAM_NEW = 1,
	DH_PARAM_NO_CHANGE = 2,
} dh_params_t;

/* confidentiality/encryption algorithm - Enums are taken as per RFC7296 Section 3.3.2*/
typedef enum {
	IKE_SA_ENCR_3DES = 3,
	IKE_SA_ENCR_AES_CBC = 12,
	IKE_SA_ENCR_AES_CTR = 13,
} enc_alg_t;


/* Pseudo-random function */
typedef enum {
	IKE_SA_PRF_HMAC_SHA1 = 2,
	IKE_SA_PRF_AES128_CBC = 4,
	IKE_SA_PRF_HMAC_SHA2_256 = 5,
} prf_alg_t;


/* integrity protection algorithm */
typedef enum {
	IKE_SA_AUTH_HMAC_SHA1_96 = 2,
	IKE_SA_AUTH_AES_XCBC_96  = 5,
	IKE_SA_AUTH_HMAC_SHA2_256_128 = 12,
} integ_alg_t;


/* DH Group */
typedef enum {
	IKE_SA_DH_GROUP_2_1024_MODP  = 2,
	IKE_SA_DH_GROUP_14_2048_MODP = 14,
} dh_grp_t;


/* dh key buffer */
typedef struct {
	uint32_t dh_key_len;
	uint8_t  dh_key[DH_BUF_SZ];
} dh_key_buf_t;


/* ike sa params */
typedef struct {
	enc_alg_t	enc_alg;		/* encryption algorithm chosen */
	uint32_t	enc_alg_key_sz;		/* for variable key length encryption algorithms */
	prf_alg_t	prf;			/* psuedo-random function */
	integ_alg_t	integ_alg;		/* integrity algorithm chosen */
	dh_grp_t	dh_type;		/* diffie hellman group */
	dh_key_buf_t	responder_pub_key;	/* dh public key from the responder */
	uint8_t		initiator_spi[SPI_BUF_SZ];
	uint8_t		responder_spi[SPI_BUF_SZ];
	uint8_t		initiator_nonce[NONCE_BUF_SZ];
	uint8_t		responder_nonce[NONCE_BUF_SZ];
} ike_sa_params_t;


/* Request Structure - Generate diffie hellman key */
typedef struct {
	dh_grp_t	dh_type;		/* diffie hellman group */
} ike_sa_gen_dh_key_req_t;


/* Response Structure - Generate diffie hellman key */
typedef struct {
	int32_t		result;			/* Generate diffie hellman key result */
	uint32_t	dh_key_id;		/* ID for tracking the dh key */
	dh_key_buf_t	pub_dh_key;		/* public dh key */
} ike_sa_gen_dh_key_rsp_t;


/* Request Structure - delete diffie hellman key */
typedef struct {
	uint32_t	dh_key_id;		/* dh key ID */
} ike_sa_del_dh_key_req_t;


/* Response Structure - delete diffie hellman key */
typedef struct {
	int32_t		result;
} ike_sa_del_dh_key_rsp_t;


/* Request Structure- initialize a new IKE SA instance */
typedef struct {
	ike_sa_params_t	init_params;	/* ike sa parameters */
	uint32_t	dh_key_id;	/* dh key ID */
} ike_sa_init_req_t;


/* Response Structure- initialize a new IKE SA instance */
typedef struct {
	int32_t		result;		/* ike sa init result */
	uint32_t	ike_sa_id;	/* ID of the ike sa instance */
} ike_sa_init_rsp_t;


/* Request Structure - re-key a IKE SA */
typedef struct {
	uint32_t	ike_sa_id;	/* ID of the ike sa instance that needs to be re-keyed */
	ike_sa_params_t	new_params;	/* updated ike sa parameters for re-keying */
	prf_alg_t	old_prf;	/* current PRF algorithm */
	uint32_t	dh_key_id;	/* dh key ID */
} ike_sa_re_key_req_t;


/* Response Structure- re-key IKE SA */
typedef struct {
	int32_t		result;		/* ike sa re-key result */
} ike_sa_re_key_rsp_t;


/* Request Structure - delete a ike session */
typedef struct {
	uint32_t	ike_sa_id;	/* ID of the ike sa instance that needs to be deleted */
} ike_sa_del_req_t;


/* Response Structure - delete a ike session */
typedef struct {
	int32_t		result;		/* ike sa delete request result */
} ike_sa_del_rsp_t;


/* Request Structure - create a child sa */
typedef struct {
	uint32_t	ike_sa_id;	/* ID of the ike sa instance */
	dh_params_t	dh_param;	/* DH params to be used */
	ike_sa_params_t	params;		/* params to be used for generating child sa keying material */
	uint32_t	dh_key_id;	/* dh key ID */
} ike_sa_new_child_sa_req_t;

/* Response Structure - create a child sa */
typedef struct {
	int32_t		result;		/* create child sa request result */
	uint32_t	child_sa_id;	/* ID of the child sa */
	uint32_t	enc_key_imem;	/* memory offset of where encryption keys are saved */
	uint32_t	integ_key_imem;	/* memory offset of where integrity keys are saved */
} ike_sa_new_child_sa_rsp_t;


/* Request Structure - delete a child sa session */
typedef struct {
	uint32_t	ike_sa_id;	/* ID of the ike sa instance that the child sa belongs to */
	uint32_t	child_sa_id;	/* ID of the child sa instance that needs to be deleted */
} ike_sa_del_child_sa_req_t;


/* Response Structure - delete a child sa session */
typedef struct {
	int32_t		result;		/* child sa delete request result */
} ike_sa_del_child_sa_rsp_t;


/* Request Structure - Generate auth Payload */
typedef struct {
	uint32_t	ike_sa_id;	/* ID of the ike sa instance */
	prf_alg_t	prf;		/* PRF algorithm */
	uint32_t	dir;		/* IKE_SA_INITIATOR or IKE_SA_RESPONDER */
	uint8_t	    	msg[IKE_SA_MAX_DATA_SIZE_BYTES];
	uint32_t	msg_size;	/* size of the data in bytes */
} ike_sa_gen_payload_req_t;


/* Response Structure - Generate auth Payload */
typedef struct {
	int32_t		result;
	uint8_t		payload_buf[MAX_PRF_DIGEST_SZ];	/* Payload data */
	uint32_t	payload_size;			/* size of payload data */
} ike_sa_gen_payload_rsp_t;

/* Request Structure - Encrypt Payload */
typedef struct {
	uint32_t	ike_sa_id;
	enc_alg_t	enc_alg;
	uint8_t		enc_alg_key_sz;
	integ_alg_t	integ_alg;
	uint8_t		payload[MAX_PAYLOAD_SZ];
	uint32_t	payload_size;
	uint8_t		assoc_data[MAX_ASSOC_DATA_SZ];
	uint32_t	assoc_data_size;
} ike_sa_enc_payload_req_t;


/* Response Structure - Encrypt Payload */
typedef struct {
	int32_t		result;
	uint8_t		enc_payload[MAX_ENC_PAYLOAD_SZ];
	uint32_t	enc_payload_size;
} ike_sa_enc_payload_rsp_t;


/* Request Structure - Decrypt Payload */
typedef struct {
	uint8_t		ike_sa_id;
	enc_alg_t	enc_alg;
	uint8_t		enc_alg_key_sz;
	integ_alg_t	integ_alg;
	uint8_t		enc_payload[MAX_ENC_PAYLOAD_SZ];
	uint32_t	enc_payload_size;
	uint8_t		assoc_data[MAX_ASSOC_DATA_SZ];
	uint32_t	assoc_data_size;
} ike_sa_dec_payload_req_t;


/* Response Structure - Decrypt Payload */
typedef struct {
	int32_t		result;
	uint8_t		payload[MAX_PAYLOAD_SZ];
	uint32_t	payload_size;
} ike_sa_dec_payload_rsp_t;

/* Initialize test keys */
typedef struct {
	int32_t		test_key_id;
} ike_sa_init_test_key_req_t;

/* Response to initialize test key */
typedef struct {
	int32_t		result;
} ike_sa_init_test_key_rsp_t;


typedef struct {
	int cmdId;
	union {
	  ike_sa_gen_dh_key_req_t	c1;
	  ike_sa_del_dh_key_req_t	c2;
	  ike_sa_init_req_t		c3;
	  ike_sa_re_key_req_t		c4;
	  ike_sa_del_req_t		c5;
	  ike_sa_new_child_sa_req_t	c6;
	  ike_sa_del_child_sa_req_t	c7;
	  ike_sa_gen_payload_req_t	c8;
	  ike_sa_enc_payload_req_t	c9;
	  ike_sa_dec_payload_req_t	c10;
	} req_buf;
} ike_sa_request_cmd_t;


typedef struct {
	int cmdId;
	union {
	  ike_sa_gen_dh_key_rsp_t	r1;
	  ike_sa_del_dh_key_rsp_t	r2;
	  ike_sa_init_rsp_t		r3;
	  ike_sa_re_key_rsp_t		r4;
	  ike_sa_del_rsp_t		r5;
	  ike_sa_new_child_sa_rsp_t	r6;
	  ike_sa_del_child_sa_rsp_t	r7;
	  ike_sa_gen_payload_rsp_t	r8;
	  ike_sa_enc_payload_rsp_t	r9;
	  ike_sa_dec_payload_rsp_t	r10;
	} ret_buf;
} ike_sa_response_cmd_t;

int32_t ike_sa_gen_dh_key(ike_sa_gen_dh_key_req_t* req, ike_sa_gen_dh_key_rsp_t* rsp);

int32_t ike_sa_del_dh_key(ike_sa_del_dh_key_req_t* req, ike_sa_del_dh_key_rsp_t* rsp);

int32_t ike_sa_init(ike_sa_init_req_t* req, ike_sa_init_rsp_t* rsp);

int32_t ike_sa_re_key(ike_sa_re_key_req_t* req, ike_sa_re_key_rsp_t* rsp);

int32_t ike_sa_del(ike_sa_del_req_t* req, ike_sa_del_rsp_t* rsp);

int32_t ike_sa_init_child_sa(ike_sa_new_child_sa_req_t* req, ike_sa_new_child_sa_rsp_t* rsp);

int32_t ike_sa_del_child_sa(ike_sa_del_child_sa_req_t* req, ike_sa_del_child_sa_rsp_t* rsp);

int32_t ike_sa_gen_auth_payload(ike_sa_gen_payload_req_t* req, ike_sa_gen_payload_rsp_t* rsp);

int32_t ike_sa_enc_payload(ike_sa_enc_payload_req_t* req, ike_sa_enc_payload_rsp_t* rsp);

int32_t ike_sa_dec_payload(ike_sa_dec_payload_req_t* req, ike_sa_dec_payload_rsp_t* rsp);

int32_t ike_sa_init_keys(void);
#endif

