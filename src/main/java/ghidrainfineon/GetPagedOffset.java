/*
 * MIT License
 * Copyright (c) 2024 Keyhan Asadi
 * 
 * Permission is hereby granted, free of charge, to any person obtaining a copy
 * of this software and associated documentation files (the "Software"), to deal
 * in the Software without restriction, including without limitation the rights
 * to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
 * copies of the Software, and to permit persons to whom the Software is
 * furnished to do so, subject to the following conditions:
 * 
 * The above copyright notice and this permission notice shall be included in all
 * copies or substantial portions of the Software.
 * 
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT.
 */
package ghidrainfineon;

import java.math.BigInteger;

import ghidra.app.plugin.processors.sleigh.SleighLanguage;
import ghidra.program.model.lang.*;
import ghidra.program.model.listing.Program;
import ghidra.program.model.pcode.*;
import ghidra.program.model.address.Address;

public class GetPagedOffset extends InjectPayloadCallother {
	private final SleighLanguage language;
	private final long uniqueBase;

	public GetPagedOffset(String name, SleighLanguage language, long uniqueBase) {
		super(name);
		this.language = language;
		this.uniqueBase = uniqueBase;
	}

	// A register-form EXTP or EXTS (and page or segment 0) has context value 0. Without
	// a stored analyzer value, the latched ExtpValue or ExtsValue register gives the page.
	private Varnode latched(Program program, Address baseAddress, String enable, String context, String stored) {
		BigInteger enabled = program.getProgramContext().getValue(program.getRegister(enable), baseAddress, false);
		if (enabled == null || !enabled.equals(BigInteger.ONE)) return null;
		RegisterValue value = program.getProgramContext().getNonDefaultValue(program.getRegister(stored), baseAddress);
		if (value != null && value.hasValue()) return null;
		BigInteger page = program.getProgramContext().getValue(program.getRegister(context), baseAddress, false);
		if (page != null && page.signum() != 0) return null;
		Register register = program.getRegister(stored);
		return new Varnode(register.getAddress(), register.getMinimumByteSize());
	}

	private long getEffectiveAddress(Program program, Address baseAddress, long offset) {
		int dppNum = Math.toIntExact((offset & 0xC000) >> 14);
		BigInteger PageRegister = program.getProgramContext().getValue(program.getRegister("DPP" + dppNum), baseAddress, false);
		BigInteger ExtpEnRegister = program.getProgramContext().getValue(program.getRegister("ExtpEn"), baseAddress, false);
		BigInteger ExtsEnRegister = program.getProgramContext().getValue(program.getRegister("ExtsEn"), baseAddress, false);

		if (ExtpEnRegister != null && ExtpEnRegister.equals(BigInteger.ONE)) {
			RegisterValue stored = program.getProgramContext().getNonDefaultValue(program.getRegister("ExtpValue"), baseAddress);
			BigInteger page = stored != null && stored.hasValue() ? stored.getUnsignedValue()
					: program.getProgramContext().getValue(program.getRegister("Extp"), baseAddress, false);
			if (page != null) {
				return ((page.longValue() & 0x3FFL) << 14) | (offset & 0x3FFF);
			}
		} else if (ExtsEnRegister != null && ExtsEnRegister.equals(BigInteger.ONE)) {
			RegisterValue stored = program.getProgramContext().getNonDefaultValue(program.getRegister("ExtsValue"), baseAddress);
			BigInteger seg = stored != null && stored.hasValue() ? stored.getUnsignedValue()
					: program.getProgramContext().getValue(program.getRegister("Exts"), baseAddress, false);
			if (seg != null) {
				return ((seg.longValue() & 0xFFL) << 16) | (offset & 0xFFFF);
			}
		} else if (PageRegister != null) {
			return ((PageRegister.longValue() & 0x3FFL) << 14) | (offset & 0x3FFF);
		}

		// No translation context available (DPP/EXTP/EXTS unknown at this site):
		// pass the raw 16-bit offset through unchanged so xref targets stay
		// consistent with the disassembly operand and with C166AddressAnalyzer's
		// translateAddress fallback.
		return offset & 0xFFFF;
	}
	
	// output = (zext(value & mask) << shift) + (offset & low)
	private PcodeOp[] dynamic(InjectContext con, Varnode value, long mask, int shift, long low) {
		var constants = language.getAddressFactory().getConstantSpace();
		var unique = language.getAddressFactory().getUniqueSpace();
		long temp = uniqueBase + ((con.baseAddr.getOffset() & 0xFFFFFF) >> 1) * 32;
		long offset = con.inputlist.getFirst().getOffset();
		Address at = con.baseAddr;
		Varnode masked = new Varnode(unique.getAddress(temp), value.getSize());
		Varnode wide = new Varnode(unique.getAddress(temp + 4), 3);
		Varnode shifted = new Varnode(unique.getAddress(temp + 8), 3);
		return new PcodeOp[] {
			new PcodeOp(at, 0, PcodeOp.INT_AND, new Varnode[] { value, new Varnode(constants.getAddress(mask), value.getSize()) }, masked),
			new PcodeOp(at, 1, PcodeOp.INT_ZEXT, new Varnode[] { masked }, wide),
			new PcodeOp(at, 2, PcodeOp.INT_LEFT, new Varnode[] { wide, new Varnode(constants.getAddress(shift), 4) }, shifted),
			new PcodeOp(at, 3, PcodeOp.INT_ADD, new Varnode[] { shifted, new Varnode(constants.getAddress(offset & low), 3) }, con.output.getFirst()),
		};
	}

	@Override
	public PcodeOp[] getPcode(Program program, InjectContext con) {
		Varnode page = latched(program, con.baseAddr, "ExtpEn", "Extp", "ExtpValue");
		if (page != null) return dynamic(con, page, 0x3FF, 14, 0x3FFF);
		Varnode segment = latched(program, con.baseAddr, "ExtsEn", "Exts", "ExtsValue");
		if (segment != null) return dynamic(con, segment, 0xFF, 16, 0xFFFF);
		PcodeOpEmitter emitter = new PcodeOpEmitter(this.language, con.baseAddr, this.uniqueBase);

		long effectiveAddress = this.getEffectiveAddress(program, con.baseAddr, con.inputlist.getFirst().getOffset());

		emitter.emitAssignConstantToVarnode(con.output.getFirst(), effectiveAddress);
		return emitter.getPcodeOps();
	}
}
