#!/usr/bin/env python3
# Copyright (c) 2014-2016 The Bitcoin Core developers
# Copyright (c) 2018-2024 The Zcash developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

# Test descendant package tracking code

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import (
    ROUND_DOWN,
    Decimal,
    JSONRPCException,
    assert_equal,
    connect_nodes,
    start_node,
    sync_blocks,
    sync_mempools,
)
from test_framework.mininode import COIN
from test_framework.zip317 import conventional_fee

# Zakura's mempool holds at most this many connected transactions (parents, children and
# siblings), and the mempool here applies the same limit.
MAX_MEMPOOL_PACKAGE_TRANSACTIONS = 3

def satoshi_round(amount):
    return  Decimal(amount).quantize(Decimal('0.00000001'), rounding=ROUND_DOWN)

class MempoolPackagesTest(BitcoinTestFramework):

    def setup_network(self):
        base_args = [
            '-debug',
            '-allowdeprecated=getnewaddress',
            '-allowdeprecated=createrawtransaction',
            '-allowdeprecated=signrawtransaction',
        ]
        self.nodes = []
        self.nodes.append(start_node(0, self.options.tmpdir, base_args))
        self.nodes.append(start_node(1, self.options.tmpdir, base_args))
        connect_nodes(self.nodes[0], 1)
        self.is_network_split = False
        self.sync_all()

    # Build a transaction that spends parent_txid:vout
    # Return amount sent
    def chain_transaction(self, node, parent_txid, vout, value, fee, num_outputs):
        send_value = satoshi_round((value - fee)/num_outputs)
        inputs = [ {'txid' : parent_txid, 'vout' : vout} ]
        outputs = {}
        for i in range(num_outputs):
            outputs[node.getnewaddress()] = send_value
        rawtx = node.createrawtransaction(inputs, outputs)
        signedtx = node.signrawtransaction(rawtx)
        txid = node.sendrawtransaction(signedtx['hex'])
        fulltx = node.getrawtransaction(txid, 1)
        assert(len(fulltx['vout']) == num_outputs) # make sure we didn't generate a change output
        return (txid, send_value)

    # Check that a transaction spending parent_txid:vout would make a package too large
    def assert_package_refused(self, node, parent_txid, vout, value, fee):
        try:
            self.chain_transaction(node, parent_txid, vout, value, fee, 1)
        except JSONRPCException as e:
            assert 'too-long-mempool-chain' in e.error['message'], e.error['message']
        else:
            assert False, "the mempool accepted a fourth transaction in a package"

    def run_test(self):
        ''' Mine some blocks and have them mature. '''
        self.nodes[0].generate(101)
        utxo = self.nodes[0].listunspent(10)
        txid = utxo[0]['txid']
        vout = utxo[0]['vout']
        value = utxo[0]['amount']

        fee = conventional_fee(10)
        # A chain of three transactions off a confirmed transaction is accepted.
        chain = []
        for i in range(MAX_MEMPOOL_PACKAGE_TRANSACTIONS):
            (txid, sent_value) = self.chain_transaction(self.nodes[0], txid, 0, value, fee, 1)
            value = sent_value
            chain.append(txid)

        # Check that the mempool has the chain, and that descendant count and fees
        # look correct.
        mempool = self.nodes[0].getrawmempool(True)
        assert_equal(len(mempool), MAX_MEMPOOL_PACKAGE_TRANSACTIONS)
        descendant_count = 1
        descendant_fees = 0
        descendant_size = 0

        for x in reversed(chain):
            assert_equal(mempool[x]['descendantcount'], descendant_count)
            descendant_fees += mempool[x]['fee']
            assert_equal(mempool[x]['modifiedfee'], mempool[x]['fee'])
            assert_equal(mempool[x]['descendantfees'], descendant_fees * COIN)
            descendant_size += mempool[x]['size']
            assert_equal(mempool[x]['descendantsize'], descendant_size)
            descendant_count += 1

        # Check that descendant modified fees includes fee deltas from
        # prioritisetransaction
        self.nodes[0].prioritisetransaction(chain[-1], 0, 1000)
        mempool = self.nodes[0].getrawmempool(True)

        descendant_fees = 0
        for x in reversed(chain):
            descendant_fees += mempool[x]['fee']
            assert_equal(mempool[x]['descendantfees'], descendant_fees * COIN + 1000)

        # A fourth transaction on the chain is refused.
        self.assert_package_refused(self.nodes[0], txid, 0, value, fee)

        # Check that prioritising a tx before it's added to the mempool works
        [blockhash] = self.nodes[0].generate(1)
        # Ensure that node 1 receives this block before we invalidate it. Otherwise there
        # is a race between node 1 sending a getdata to node 0, and node 0 invalidating
        # the block, that when triggered causes:
        # - node 0 to ignore node 1's "old" getdata;
        # - node 1 to timeout and disconnect node 0;
        # - node 0 and node 1 to have different chain tips, so sync_blocks times out.
        self.sync_all()
        assert_equal(self.nodes[0].getrawmempool(True), {})
        self.nodes[0].prioritisetransaction(chain[-1], None, 2000)
        self.nodes[0].invalidateblock(blockhash)
        mempool = self.nodes[0].getrawmempool(True)

        descendant_fees = 0
        for x in reversed(chain):
            descendant_fees += mempool[x]['fee']
            if (x == chain[-1]):
                assert_equal(mempool[x]['modifiedfee'], mempool[x]['fee']+satoshi_round(0.00002))
            assert_equal(mempool[x]['descendantfees'], descendant_fees * COIN + 2000)

        # Reconsider the above block to clear the mempool again before the next test phase.
        self.nodes[0].reconsiderblock(blockhash)
        assert_equal(self.nodes[0].getbestblockhash(), blockhash)
        assert_equal(self.nodes[0].getrawmempool(True), {})

        # Siblings count too: a parent with ten outputs takes two children, not three.
        txid = utxo[1]['txid']
        value = utxo[1]['amount']
        vout = utxo[1]['vout']
        (parent_transaction, sent_value) = self.chain_transaction(self.nodes[0], txid, vout, value, fee, 10)
        for i in range(MAX_MEMPOOL_PACKAGE_TRANSACTIONS - 1):
            self.chain_transaction(self.nodes[0], parent_transaction, i, sent_value, fee, 1)
        mempool = self.nodes[0].getrawmempool(True)
        assert_equal(mempool[parent_transaction]['descendantcount'], MAX_MEMPOOL_PACKAGE_TRANSACTIONS)
        self.assert_package_refused(
            self.nodes[0], parent_transaction, MAX_MEMPOOL_PACKAGE_TRANSACTIONS - 1, sent_value, fee)

        # Test reorg handling
        # First, the basics:
        self.nodes[0].generate(1)
        print("syncing blocks")
        sync_blocks(self.nodes, timeout=480)
        self.nodes[1].invalidateblock(self.nodes[0].getbestblockhash())
        self.nodes[1].reconsiderblock(self.nodes[0].getbestblockhash())

        # Now test the case where node1 has a transaction T in its mempool that
        # depends on transactions A and B which are in a mined block, and the
        # block containing A and B is disconnected, so that T and its ancestors
        # make a package too large for the mempool, which then drops T.

        # Create 3 transactions, like so:
        # Tx0 -> Tx1 (vout0)
        #   \--> Tx2 (vout1)
        #
        # Mine them in the next block, then generate a new tx3 that spends
        # Tx1 and Tx2, and add to node1's mempool, then disconnect the
        # last block.

        # Create tx0 with 2 outputs
        utxo = self.nodes[0].listunspent()
        txid = utxo[0]['txid']
        value = utxo[0]['amount']
        vout = utxo[0]['vout']

        fee = conventional_fee(8)
        send_value = satoshi_round((value - fee)/2)
        inputs = [ {'txid' : txid, 'vout' : vout} ]
        outputs = {}
        for i in range(2):
            outputs[self.nodes[0].getnewaddress()] = send_value
        rawtx = self.nodes[0].createrawtransaction(inputs, outputs)
        signedtx = self.nodes[0].signrawtransaction(rawtx)
        tx0_id = self.nodes[0].sendrawtransaction(signedtx['hex'])

        # Create tx1 and tx2
        (tx1_id, tx1_value) = self.chain_transaction(self.nodes[0], tx0_id, 0, send_value, fee, 1)
        (tx2_id, tx2_value) = self.chain_transaction(self.nodes[0], tx0_id, 1, send_value, fee, 1)

        # Mine these in a block
        self.nodes[0].generate(1)
        self.sync_all()

        # Now generate tx3, with a big fee
        inputs = [ {'txid' : tx1_id, 'vout': 0}, {'txid' : tx2_id, 'vout': 0} ]
        outputs = { self.nodes[0].getnewaddress() : tx1_value + tx2_value - 4*fee }
        rawtx = self.nodes[0].createrawtransaction(inputs, outputs)
        signedtx = self.nodes[0].signrawtransaction(rawtx)
        txid = self.nodes[0].sendrawtransaction(signedtx['hex'])
        sync_mempools(self.nodes)

        # Now try to disconnect the tip on each node...
        self.nodes[1].invalidateblock(self.nodes[1].getbestblockhash())
        self.nodes[0].invalidateblock(self.nodes[0].getbestblockhash())
        sync_blocks(self.nodes)

        # Each node takes tx0, tx1 and tx2 back and drops tx3, which would make a
        # package of four.
        for node in self.nodes:
            mempool = set(node.getrawmempool())
            assert {tx0_id, tx1_id, tx2_id}.issubset(mempool), mempool
            assert txid not in mempool

if __name__ == '__main__':
    MempoolPackagesTest().main()
