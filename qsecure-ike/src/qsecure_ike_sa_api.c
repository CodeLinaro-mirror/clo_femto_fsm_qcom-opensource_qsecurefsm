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

/********************************************************************
QSECUREFSM Ike and Child SA management API
*********************************************************************/

#include <stdint.h>
#include <string.h>
#include <stdio.h>
#include <stdlib.h>
#include <stddef.h>
#include <stdbool.h>
#include <unistd.h>
#include <dirent.h>
#include <fcntl.h>
#include <pthread.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <sys/ioctl.h>
#include <errno.h>
#include <linux/msm_ion.h>
#include <time.h>
#include <sys/mman.h>
#include <getopt.h>
#include "qsecure_ike_sa_api.h"
#include "qsecure_fsm_api.h"


int32_t ike_sa_gen_dh_key(ike_sa_gen_dh_key_req_t* req, ike_sa_gen_dh_key_rsp_t* rsp)
{

	int ret = 0;
	ike_sa_request_cmd_t qseeReq = {0};

	qseeReq.cmdId = QSEECOM_FSM_IKE_SA_CMD_GEN_DH_KEY;

	memcpy((void *)&(qseeReq.req_buf), (void *)req, sizeof(ike_sa_gen_dh_key_req_t));

	ret = Qsecurefsm_send_service_cmd((void *)&qseeReq,
				sizeof(ike_sa_request_cmd_t), (void *)rsp,
				sizeof(ike_sa_gen_dh_key_rsp_t),
				QSEECOM_FSM_IKE_SA_REQ_RSP);
	return ret;
}


int32_t ike_sa_del_dh_key(ike_sa_del_dh_key_req_t* req, ike_sa_del_dh_key_rsp_t* rsp)
{

	int ret = 0;
	ike_sa_request_cmd_t qseeReq = {0};

	qseeReq.cmdId = QSEECOM_FSM_IKE_SA_CMD_DEL_DH_KEY;

	memcpy((void *)&(qseeReq.req_buf), (void *)req, sizeof(ike_sa_del_dh_key_req_t));

	ret = Qsecurefsm_send_service_cmd((void *)&qseeReq,
				sizeof(ike_sa_request_cmd_t), (void *)rsp,
				sizeof(ike_sa_del_dh_key_rsp_t),
				QSEECOM_FSM_IKE_SA_REQ_RSP);
	return ret;
}


int32_t ike_sa_init(ike_sa_init_req_t* req, ike_sa_init_rsp_t* rsp)
{

	int ret = 0;
	ike_sa_request_cmd_t qseeReq = {0};

	qseeReq.cmdId = QSEECOM_FSM_IKE_SA_CMD_INIT;

	memcpy((void *)&(qseeReq.req_buf), (void *)req, sizeof(ike_sa_init_req_t));

	ret = Qsecurefsm_send_service_cmd((void *)&qseeReq,
				sizeof(ike_sa_request_cmd_t), (void *)rsp,
				sizeof(ike_sa_init_rsp_t),
				QSEECOM_FSM_IKE_SA_REQ_RSP);
	return ret;
}


int32_t ike_sa_re_key(ike_sa_re_key_req_t* req, ike_sa_re_key_rsp_t* rsp)
{
	int ret = 0;
	ike_sa_request_cmd_t qseeReq = {0};

	qseeReq.cmdId = QSEECOM_FSM_IKE_SA_CMD_RE_KEY;

	memcpy((void *)&(qseeReq.req_buf), (void *)req, sizeof(ike_sa_re_key_req_t));

	ret = Qsecurefsm_send_service_cmd((void *)&qseeReq,
				sizeof(ike_sa_request_cmd_t), (void *)rsp,
				sizeof(ike_sa_re_key_rsp_t),
				QSEECOM_FSM_IKE_SA_REQ_RSP);
	return ret;
}


int32_t ike_sa_del(ike_sa_del_req_t* req, ike_sa_del_rsp_t* rsp)
{
	int ret = 0;
	ike_sa_request_cmd_t qseeReq = {0};

	qseeReq.cmdId = QSEECOM_FSM_IKE_SA_CMD_DEL;

	memcpy((void *)&(qseeReq.req_buf), (void *)req, sizeof(ike_sa_del_req_t));

	ret = Qsecurefsm_send_service_cmd((void *)&qseeReq,
				sizeof(ike_sa_request_cmd_t), (void *)rsp,
				sizeof(ike_sa_del_rsp_t),
				QSEECOM_FSM_IKE_SA_REQ_RSP);

	return ret;
}


int32_t ike_sa_init_child_sa(ike_sa_new_child_sa_req_t* req, ike_sa_new_child_sa_rsp_t* rsp)
{
	int ret = 0;
	ike_sa_request_cmd_t qseeReq = {0};

	qseeReq.cmdId = QSEECOM_FSM_IKE_SA_CMD_CHILD_SA_INIT;

	memcpy((void *)&(qseeReq.req_buf), (void *)req, sizeof(ike_sa_new_child_sa_req_t));

	ret = Qsecurefsm_send_service_cmd((void *)&qseeReq,
				sizeof(ike_sa_request_cmd_t), (void *)rsp,
				sizeof(ike_sa_new_child_sa_rsp_t),
				QSEECOM_FSM_IKE_SA_REQ_RSP);
	return ret;
}


int32_t ike_sa_del_child_sa(ike_sa_del_child_sa_req_t* req, ike_sa_del_child_sa_rsp_t* rsp)
{
	int ret = 0;
	ike_sa_request_cmd_t qseeReq = {0};

	qseeReq.cmdId = QSEECOM_FSM_IKE_SA_CMD_CHILD_SA_DEL;

	memcpy((void *)&(qseeReq.req_buf), (void *)req, sizeof(ike_sa_del_child_sa_req_t));

	ret = Qsecurefsm_send_service_cmd((void *)&qseeReq,
				sizeof(ike_sa_request_cmd_t), (void *)rsp,
				sizeof(ike_sa_del_child_sa_rsp_t),
				QSEECOM_FSM_IKE_SA_REQ_RSP);
	return ret;
}


int32_t ike_sa_gen_auth_payload(ike_sa_gen_payload_req_t* req, ike_sa_gen_payload_rsp_t* rsp)
{
	int ret = 0;
	ike_sa_request_cmd_t qseeReq = {0};

	qseeReq.cmdId = QSEECOM_FSM_IKE_SA_CMD_GEN_AUTH_PAYLOAD;

	memcpy((void *)&(qseeReq.req_buf), (void *)req, sizeof(ike_sa_gen_payload_req_t));

	ret = Qsecurefsm_send_service_cmd((void *)&qseeReq,
				sizeof(ike_sa_request_cmd_t), (void *)rsp,
				sizeof(ike_sa_gen_payload_rsp_t),
				QSEECOM_FSM_IKE_SA_REQ_RSP);
	return ret;
}


int32_t ike_sa_enc_payload(ike_sa_enc_payload_req_t* req, ike_sa_enc_payload_rsp_t* rsp)
{
	int ret = 0;
	ike_sa_request_cmd_t qseeReq = {0};

	qseeReq.cmdId = QSEECOM_FSM_IKE_SA_CMD_ENC_PAYLOAD;

	memcpy((void *)&(qseeReq.req_buf), (void *)req, sizeof(ike_sa_enc_payload_req_t));

	ret = Qsecurefsm_send_service_cmd((void *)&qseeReq,
				sizeof(ike_sa_request_cmd_t), (void *)rsp,
				sizeof(ike_sa_enc_payload_rsp_t),
				QSEECOM_FSM_IKE_SA_REQ_RSP);
	return ret;
}

int32_t ike_sa_dec_payload(ike_sa_dec_payload_req_t* req, ike_sa_dec_payload_rsp_t* rsp)
{
	int ret = 0;
	ike_sa_request_cmd_t qseeReq = {0};

	qseeReq.cmdId = QSEECOM_FSM_IKE_SA_CMD_DEC_PAYLOAD;

	memcpy((void *)&(qseeReq.req_buf), (void *)req, sizeof(ike_sa_dec_payload_req_t));

	ret = Qsecurefsm_send_service_cmd((void *)&qseeReq,
				sizeof(ike_sa_request_cmd_t), (void *)rsp,
				sizeof(ike_sa_dec_payload_rsp_t),
				QSEECOM_FSM_IKE_SA_REQ_RSP);
	return ret;
}

int32_t ike_sa_init_keys(void)
{
	int ret = 0;
	ike_sa_request_cmd_t qseeReq = {0};

	/* Request and Response is not currently used. Added as a place holder
	 * to enable multiple set of test keys if needed */
	ike_sa_init_test_key_req_t req = {0};
	ike_sa_init_test_key_rsp_t rsp = {0};

	qseeReq.cmdId = QSEECOM_FSM_IKE_SA_INIT_TEST_KEYS;

	memcpy((void *)&(qseeReq.req_buf), (void *)&req, sizeof(ike_sa_dec_payload_req_t));

	 ret = Qsecurefsm_send_service_cmd((void *)&qseeReq,
				sizeof(ike_sa_request_cmd_t), (void *)&rsp,
				sizeof(ike_sa_init_test_key_rsp_t),
				QSEECOM_FSM_IKE_SA_REQ_RSP);
	return ret;
}
