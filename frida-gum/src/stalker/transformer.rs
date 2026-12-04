/*
 * Copyright © 2020-2021 Keegan Saunders
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

use crate::CpuContextAccess;
use frida_gum_sys::Insn;

use {
    crate::{CpuContext, Gum, instruction_writer::TargetInstructionWriter},
    core::{ffi::c_void, marker::PhantomData},
};

#[cfg(not(feature = "std"))]
use alloc::boxed::Box;

pub struct StalkerIterator<'a> {
    iterator: *mut frida_gum_sys::GumStalkerIterator,
    phantom: PhantomData<&'a frida_gum_sys::GumStalkerIterator>,
}

extern "C" fn put_callout_callback(
    cpu_context: *mut frida_gum_sys::GumCpuContext,
    user_data: *mut c_void,
) {
    let mut f = unsafe { Box::from_raw(user_data as *mut Box<dyn FnMut(CpuContext)>) };
    f(CpuContext::from_raw(
        cpu_context,
        CpuContextAccess::CpuCcontextReadWrite,
    ));
    // Leak the box again, we want to destruct it in the data_destroy callback.
    //
    Box::leak(f);
}

unsafe extern "C" fn put_callout_destroy(user_data: *mut c_void) {
    unsafe {
        let _ = Box::from_raw(user_data as *mut Box<dyn FnMut(CpuContext)>);
    }
}

/// Memory-access category reported by [`StalkerIterator::memory_access`].
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
#[repr(i32)]
pub enum MemoryAccess {
    /// Other code is allowed to access the page concurrently.
    Open = frida_gum_sys::GumMemoryAccess_GUM_MEMORY_ACCESS_OPEN as _,
    /// The instruction has exclusive access to the page.
    Exclusive = frida_gum_sys::GumMemoryAccess_GUM_MEMORY_ACCESS_EXCLUSIVE as _,
}

impl<'a> StalkerIterator<'a> {
    fn from_raw(iterator: *mut frida_gum_sys::GumStalkerIterator) -> StalkerIterator<'a> {
        StalkerIterator {
            iterator,
            phantom: PhantomData,
        }
    }

    pub fn keep_instr(&self) {
        unsafe { frida_gum_sys::gum_stalker_iterator_keep(self.iterator) };
    }

    pub fn put_callout(&self, callout: impl FnMut(CpuContext)) {
        unsafe {
            let user_data = Box::leak(Box::new(Box::new(callout) as Box<dyn FnMut(CpuContext)>))
                as *mut _ as *mut c_void;

            frida_gum_sys::gum_stalker_iterator_put_callout(
                self.iterator,
                Some(put_callout_callback),
                user_data,
                Some(put_callout_destroy),
            )
        };
    }

    pub fn put_chaining_return(&self) {
        unsafe { frida_gum_sys::gum_stalker_iterator_put_chaining_return(self.iterator) };
    }

    /// Get the underlying capstone handle used to decode instructions.
    ///
    /// The handle is owned by the iterator and is valid only for the lifetime
    /// of the current transformer callback. Pass it to capstone's `cs_*` APIs
    /// to inspect instructions in greater depth than the default `Insn` view.
    pub fn capstone_handle(&self) -> frida_gum_sys::csh {
        unsafe { frida_gum_sys::gum_stalker_iterator_get_capstone(self.iterator) }
    }

    /// Get the memory-access category of the current instruction.
    ///
    /// `Exclusive` means the instruction is operating on a region that is
    /// guaranteed not to race with other code; `Open` is the default.
    pub fn memory_access(&self) -> MemoryAccess {
        let raw = unsafe { frida_gum_sys::gum_stalker_iterator_get_memory_access(self.iterator) };
        if raw == frida_gum_sys::GumMemoryAccess_GUM_MEMORY_ACCESS_EXCLUSIVE {
            MemoryAccess::Exclusive
        } else {
            MemoryAccess::Open
        }
    }
}

use frida_gum_sys::cs_insn;

pub struct Instruction<'a> {
    parent: *mut frida_gum_sys::GumStalkerIterator,
    instr: Insn,
    phantom: PhantomData<&'a *const cs_insn>,
}

impl<'a> Instruction<'a> {
    fn from_raw(
        parent: *mut frida_gum_sys::GumStalkerIterator,
        instr: *const cs_insn,
    ) -> Instruction<'a> {
        Instruction {
            parent,
            instr: unsafe { Insn::from_raw(instr) },
            phantom: PhantomData,
        }
    }

    pub fn keep(&self) {
        unsafe { frida_gum_sys::gum_stalker_iterator_keep(self.parent) };
    }

    pub fn put_callout(&self, callout: impl FnMut(CpuContext)) {
        unsafe {
            let user_data = Box::leak(Box::new(Box::new(callout) as Box<dyn FnMut(CpuContext)>))
                as *mut _ as *mut c_void;

            frida_gum_sys::gum_stalker_iterator_put_callout(
                self.parent,
                Some(put_callout_callback),
                user_data,
                Some(put_callout_destroy),
            )
        };
    }

    pub fn put_chaining_return(&self) {
        unsafe { frida_gum_sys::gum_stalker_iterator_put_chaining_return(self.parent) };
    }

    pub fn instr(&self) -> &Insn {
        &self.instr
    }

    /// Get the capstone handle for decoding (see
    /// [`StalkerIterator::capstone_handle`]).
    pub fn capstone_handle(&self) -> frida_gum_sys::csh {
        unsafe { frida_gum_sys::gum_stalker_iterator_get_capstone(self.parent) }
    }

    /// Reserve a register to hold this thread's user data, the pointer the transformer gives
    /// Stalker for each thread it follows, and get it as a capstone register. Code the
    /// transformer writes before this instruction may use it.
    ///
    /// Unless a register is already reserved, this writes code that saves the register and
    /// loads the pointer into it. The register is given back, and its value restored, before
    /// the first instruction that uses it and at the end of the block.
    ///
    /// Gum prefers a register this instruction does not use. It chooses among a few, only two
    /// on 32-bit x86 (ESI and EDI). When this instruction uses them all, it still gets one,
    /// given back before the instruction runs.
    ///
    /// Returns `None` only if Gum answers with capstone's invalid register.
    pub fn user_data_reg(&self) -> Option<frida_gum_sys::GumCpuReg> {
        let register =
            unsafe { frida_gum_sys::gum_stalker_iterator_get_user_data_reg(self.parent) };
        // Zero is capstone's invalid register on every architecture.
        (register as i64 != 0).then_some(register)
    }

    /// Get the memory-access category of this instruction.
    pub fn memory_access(&self) -> MemoryAccess {
        let raw = unsafe { frida_gum_sys::gum_stalker_iterator_get_memory_access(self.parent) };
        if raw == frida_gum_sys::GumMemoryAccess_GUM_MEMORY_ACCESS_EXCLUSIVE {
            MemoryAccess::Exclusive
        } else {
            MemoryAccess::Open
        }
    }
}

impl<'a> Iterator for StalkerIterator<'a> {
    type Item = Instruction<'a>;

    fn next(&mut self) -> Option<Instruction<'a>> {
        let mut instr: *const cs_insn = core::ptr::null();
        if unsafe { frida_gum_sys::gum_stalker_iterator_next(self.iterator, &mut instr as *mut _) }
            != 0
        {
            Some(Instruction::from_raw(self.iterator, instr))
        } else {
            None
        }
    }
}

pub struct StalkerOutput<'a> {
    pub output: *mut frida_gum_sys::GumStalkerOutput,
    phantom: PhantomData<&'a frida_gum_sys::GumStalkerOutput>,
}

impl<'a> StalkerOutput<'a> {
    fn from_raw(output: *mut frida_gum_sys::GumStalkerOutput) -> StalkerOutput<'a> {
        StalkerOutput {
            output,
            phantom: PhantomData,
        }
    }

    /// Obtain an [`crate::instruction_writer::InstructionWriter`] for inserting into the stream.
    pub fn writer(&self) -> TargetInstructionWriter {
        unsafe {
            #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
            let writer = TargetInstructionWriter::from_raw((*self.output).writer.x86);
            #[cfg(target_arch = "aarch64")]
            let writer = TargetInstructionWriter::from_raw((*self.output).writer.arm64);
            #[cfg(target_arch = "arm")]
            let writer = TargetInstructionWriter::from_raw((*self.output).writer.arm);

            writer
        }
    }
}

extern "C" fn transformer_callback(
    iterator: *mut frida_gum_sys::GumStalkerIterator,
    output: *mut frida_gum_sys::GumStalkerOutput,
    user_data: *mut c_void,
) {
    let mut f =
        unsafe { Box::from_raw(user_data as *mut Box<dyn FnMut(StalkerIterator, StalkerOutput)>) };
    f(
        StalkerIterator::from_raw(iterator),
        StalkerOutput::from_raw(output),
    );
    // Leak the box again, we want to destruct it in the data_destroy callback.
    //
    Box::leak(f);
}

unsafe extern "C" fn transformer_destroy(user_data: *mut c_void) {
    unsafe {
        let _ = Box::from_raw(user_data as *mut Box<dyn FnMut(StalkerIterator, StalkerOutput)>);
    }
}

pub struct Transformer<'a> {
    pub(crate) transformer: *mut frida_gum_sys::GumStalkerTransformer,
    phantom: PhantomData<&'a frida_gum_sys::GumStalkerTransformer>,
}

impl<'a> Transformer<'a> {
    pub fn from_callback<'b>(
        _gum: &'b Gum,
        callback: impl FnMut(StalkerIterator, StalkerOutput) + 'a,
    ) -> Transformer<'a>
    where
        'b: 'a,
    {
        let user_data = Box::leak(Box::new(
            Box::new(callback) as Box<dyn FnMut(StalkerIterator, StalkerOutput)>
        )) as *mut _ as *mut c_void;

        Transformer {
            transformer: unsafe {
                frida_gum_sys::gum_stalker_transformer_make_from_callback(
                    Some(transformer_callback),
                    user_data,
                    Some(transformer_destroy),
                )
            },
            phantom: PhantomData,
        }
    }
}

impl Drop for Transformer<'_> {
    fn drop(&mut self) {
        unsafe { frida_gum_sys::g_object_unref(self.transformer as *mut c_void) }
    }
}
