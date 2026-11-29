/*
 * See the dyninst/COPYRIGHT file for copyright information.
 *
 * We provide the Paradyn Tools (below described as "Paradyn")
 * on an AS IS basis, and do not warrant its validity or performance.
 * We reserve the right to update, modify, or discontinue this
 * software at any time.  We shall have no obligation to supply such
 * updates or modifications or any other form of support to you.
 *
 * By your use of Paradyn, you understand and agree that we (or any
 * other person or entity with proprietary rights in Paradyn) are
 * under no obligation to provide either maintenance services,
 * update services, notices of latent defects, or correction of
 * defects for Paradyn.
 *
 * This library is free software; you can redistribute it and/or
 * modify it under the terms of the GNU Lesser General Public
 * License as published by the Free Software Foundation; either
 * version 2.1 of the License, or (at your option) any later version.
 *
 * This library is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
 * Lesser General Public License for more details.
 *
 * You should have received a copy of the GNU Lesser General Public
 * License along with this library; if not, write to the Free Software
 * Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA 02110-1301 USA
 */
#ifndef PARSEAPI_THUNK_CACHE_H
#define PARSEAPI_THUNK_CACHE_H

#include <utility>
#include <vector>
#include <boost/functional/hash.hpp>
#include "concurrent.h"
#include "dyntypes.h"
#include "registers/MachRegister.h"

namespace Dyninst {
namespace ParseAPI {

class CodeRegion;

// One thunk call found by IndirectControlFlowAnalyzer::FindAllThunks.
struct ThunkCacheEntry {
    Address insn;      // address of the call to the thunk
    MachRegister reg;  // a register the thunk's first instruction writes
    Address value;     // value of reg after the thunk, plus the adjustment
};

// Results of scanning one block's bytes for thunk calls, shared by every
// jump-table analysis of the CodeObject.
//
// NewJumpTableAnalysis scans every block that reaches the indirect jump,
// for every jump table, and again each time a table is re-analyzed.  A
// function with hundreds of tables thus decoded itself hundreds of times.
// What the scan finds in [start, end) of a region depends only on the code
// bytes (the call, its target and the instruction after the call), so it
// is cached under (region, start, end).  A block that is split later has a
// new end, and so a new key; the old entry is simply no longer used.
// Code bytes change only in defensive mode (dyninstAPI rewrites overwritten
// code in place), where FindAllThunks does not use the cache.  Entries live
// as long as the Parser.
class ThunkCache {
  public:
    using Key = std::pair<CodeRegion *, std::pair<Address, Address>>;
    using Entries = std::vector<ThunkCacheEntry>;

    bool find(Key const &k, Entries &out) const {
        dyn_c_hash_map<Key, Entries>::const_accessor a;
        if (!map_.find(a, k)) return false;
        out = a->second;
        return true;
    }

    // Two threads may scan the same block at once; both get the same result,
    // so the first insert wins and the second is dropped.
    void insert(Key const &k, Entries const &e) {
        map_.insert(std::make_pair(k, e));
    }

  private:
    dyn_c_hash_map<Key, Entries> map_;
};

}
}

#endif
