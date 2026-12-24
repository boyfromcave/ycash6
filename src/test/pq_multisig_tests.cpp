// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

// Falcon multisig, the opcode: not implemented yet, so 0xc3 is a bad opcode.

#include "script/interpreter.h"
#include "script/pqmultisig.h"

#include "test/test_bitcoin.h"

#include <boost/test/unit_test.hpp>

BOOST_FIXTURE_TEST_SUITE(pq_multisig_tests, BasicTestingSetup)

typedef std::vector<unsigned char> valtype;

static ScriptError Eval(const CScript& script, unsigned int flags)
{
    std::vector<valtype> stack;
    ScriptError err = SCRIPT_ERR_UNKNOWN_ERROR;
    BOOST_CHECK_EQUAL(EvalScript(stack, script, flags, BaseSignatureChecker(), 1, &err), err == SCRIPT_ERR_OK);
    return err;
}

BOOST_AUTO_TEST_CASE(not_built)
{
    BOOST_CHECK(!PQMultisigBuilt());
    std::vector<valtype> stack;
    ScriptError err = SCRIPT_ERR_OK;
    BOOST_CHECK(!EvalPQMultisig(stack, CScript(), SCRIPT_VERIFY_PQ, BaseSignatureChecker(), 1, &err));
    BOOST_CHECK_EQUAL(err, SCRIPT_ERR_BAD_OPCODE);

    BOOST_CHECK_EQUAL((int)OP_CHECKPQMULTISIG, 0xc3);
    BOOST_CHECK_EQUAL(std::string(GetOpName(OP_CHECKPQMULTISIG)), "OP_CHECKPQMULTISIG");
    CScript falcon;   // a well-formed OP_CHECKPQSIG that pushes false
    falcon << valtype(520, 1) << valtype(147, 1) << OP_2 << valtype(520, 1) << valtype(377, 1) << OP_2 << valtype(32, 1) << OP_2 << OP_CHECKPQSIG;
    for (const unsigned int flags : {0U, 0U | SCRIPT_VERIFY_PQ, 0U | SCRIPT_VERIFY_PQ | SCRIPT_VERIFY_PQ_FALCON}) {
        BOOST_CHECK_EQUAL(Eval(CScript() << OP_CHECKPQMULTISIG, flags), SCRIPT_ERR_BAD_OPCODE);
        BOOST_CHECK_EQUAL(Eval(CScript() << OP_0 << OP_IF << OP_CHECKPQMULTISIG << OP_ENDIF, flags), SCRIPT_ERR_OK);
    }
    // After an executed OP_CHECKPQSIG it is a bad opcode too, not a count error.
    BOOST_CHECK_EQUAL(Eval(falcon, SCRIPT_VERIFY_PQ | SCRIPT_VERIFY_PQ_FALCON), SCRIPT_ERR_OK);
    BOOST_CHECK_EQUAL(Eval(CScript(falcon) << OP_CHECKPQMULTISIG, SCRIPT_VERIFY_PQ | SCRIPT_VERIFY_PQ_FALCON), SCRIPT_ERR_BAD_OPCODE);
    // Unexecuted it counts to the 201 operations, as any opcode.
    CScript many = CScript() << OP_0 << OP_IF;
    for (int i = 0; i < 199; i++) many << OP_CHECKPQMULTISIG;
    BOOST_CHECK_EQUAL(Eval(CScript(many) << OP_ENDIF, 0), SCRIPT_ERR_OK);
    BOOST_CHECK_EQUAL(Eval(CScript(many) << OP_CHECKPQMULTISIG << OP_ENDIF, 0), SCRIPT_ERR_OP_COUNT);
    // No signature operation of consensus.
    BOOST_CHECK_EQUAL((CScript() << OP_CHECKPQMULTISIG).GetSigOpCount(false), 0U);
}

BOOST_AUTO_TEST_CASE(error_texts)
{
    BOOST_CHECK_EQUAL(std::string(ScriptErrorString(SCRIPT_ERR_PQ_MULTISIG_POLICY)), "OP_CHECKPQMULTISIG policy malformed");
    BOOST_CHECK_EQUAL(std::string(ScriptErrorString(SCRIPT_ERR_PQ_MULTISIG_HASH)), "OP_CHECKPQMULTISIG policy does not match the output");
    BOOST_CHECK_EQUAL(std::string(ScriptErrorString(SCRIPT_ERR_PQ_MULTISIG_KEY)), "OP_CHECKPQMULTISIG key not in the policy or out of order");
    BOOST_CHECK_EQUAL(std::string(ScriptErrorString(SCRIPT_ERR_PQ_MULTISIG_SIG)), "OP_CHECKPQMULTISIG signature invalid");
}

BOOST_AUTO_TEST_SUITE_END()
