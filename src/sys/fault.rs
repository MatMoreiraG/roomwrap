// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Failing on purpose, for tests: every step of a run that changes something
//! outside it, or that such a change depends on, first calls [`step`]. In a
//! normal build that does nothing.

#[cfg(not(test))]
#[inline(always)]
pub(crate) fn step(_what: &'static str) -> std::io::Result<()> {
    Ok(())
}

#[cfg(test)]
pub(crate) use plan::step;

#[cfg(test)]
pub(crate) mod plan {
    use std::cell::RefCell;
    use std::io;

    /// How a run goes wrong at a step.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(crate) enum Fault {
        /// That step fails, and the ones after it work.
        Once,
        /// That step fails and so does every one after it: what is on disk
        /// is what a run killed there leaves.
        FromThenOn,
    }

    #[derive(Default)]
    struct Plan {
        fault: Option<(usize, Fault)>,
        steps: Vec<&'static str>,
    }

    thread_local!(static PLAN: RefCell<Plan> = RefCell::default());

    pub(crate) fn step(what: &'static str) -> io::Result<()> {
        PLAN.with_borrow_mut(|plan| {
            plan.steps.push(what);
            let now = plan.steps.len();
            match plan.fault {
                Some((at, Fault::Once)) if now == at => {}
                Some((at, Fault::FromThenOn)) if now >= at => {}
                _ => return Ok(()),
            }
            Err(io::Error::other(format!("made to fail: {what}")))
        })
    }

    /// Run `f` with the `at`th step on this thread failing. Returns what it
    /// gave and the step that failed, if it got that far.
    pub(crate) fn failing<T>(
        at: usize,
        fault: Fault,
        f: impl FnOnce() -> T,
    ) -> (T, Option<&'static str>) {
        PLAN.set(Plan {
            fault: Some((at, fault)),
            steps: Vec::new(),
        });
        let result = f();
        let plan = PLAN.take();
        (result, plan.steps.get(at - 1).copied())
    }
}
