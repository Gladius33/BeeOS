//! Bounded cooperative actor runtime. Trusted single-BSP kernel only.
//! IDs are never reused; callers cannot select the source of a message.
const TASKS: usize = 8;
const DEPTH: usize = 4;
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct TaskId(u8);
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State { Unused, Ready, Running, Blocked, Exited }
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Message { pub(crate) sender: TaskId, pub(crate) value: u64 }
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Receive { Message(Message), Blocked, Denied }
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Send { Sent, Full, Denied }
#[derive(Clone, Copy)]
struct Task {
    state: State,
    allowed: Option<TaskId>,
    queue: [Option<Message>; DEPTH],
    head: usize,
    len: usize,
}
const EMPTY: Task = Task { state: State::Unused, allowed: None,
    queue: [None; DEPTH], head: 0, len: 0 };
pub(crate) struct Runtime { tasks: [Task; TASKS], current: Option<TaskId>, cursor: usize }
impl Runtime {
    pub(crate) const fn new() -> Self {
        Self { tasks: [EMPTY; TASKS], current: None, cursor: 0 }
    }
    pub(crate) fn spawn(&mut self) -> Option<TaskId> {
        if self.current.is_some() { return None; }
        let i = self.tasks.iter().position(|t| t.state == State::Unused)?;
        self.tasks[i].state = State::Ready;
        Some(TaskId(i as u8))
    }
    // Kernel-only provisioning, immutable for this task's lifetime.
    pub(crate) fn bind(&mut self, receiver: TaskId, sender: TaskId) -> bool {
        if self.current.is_some() || receiver == sender { return false; }
        let Some(s) = self.tasks.get(sender.0 as usize) else { return false; };
        if s.state != State::Ready { return false; }
        let Some(r) = self.tasks.get_mut(receiver.0 as usize) else { return false; };
        if r.state != State::Ready || r.allowed.is_some() { return false; }
        r.allowed = Some(sender);
        true
    }
    pub(crate) fn dispatch(&mut self) -> Option<TaskId> {
        if self.current.is_some() { return None; }
        for n in 0..TASKS {
            let i = (self.cursor+n)%TASKS;
            if self.tasks[i].state == State::Ready {
                self.tasks[i].state = State::Running;
                self.cursor = (i+1)%TASKS;
                let id = TaskId(i as u8);
                self.current = Some(id);
                return Some(id);
            }
        }
        None
    }
    pub(crate) fn yield_now(&mut self) -> bool {
        let Some(id) = self.current.take() else { return false; };
        self.tasks[id.0 as usize].state = State::Ready;
        true
    }
    pub(crate) fn exit(&mut self) -> bool {
        let Some(id) = self.current.take() else { return false; };
        let t = &mut self.tasks[id.0 as usize];
        *t = EMPTY;
        t.state = State::Exited; // Never reuse identity or queued data.
        // Wake receivers blocked on this sender; receive returns Denied
        // once previously sent messages have been drained.
        for r in &mut self.tasks {
            if r.allowed == Some(id) && r.state == State::Blocked {
                r.state = State::Ready;
            }
        }
        true
    }
    pub(crate) fn send(&mut self, receiver: TaskId, value: u64) -> Send {
        let Some(sender) = self.current else { return Send::Denied; };
        let Some(r) = self.tasks.get_mut(receiver.0 as usize) else { return Send::Denied; };
        if !matches!(r.state, State::Ready | State::Blocked) || r.allowed != Some(sender) {
            return Send::Denied;
        }
        if r.len == DEPTH { return Send::Full; }
        r.queue[(r.head+r.len)%DEPTH] = Some(Message { sender, value });
        r.len += 1;
        if r.state == State::Blocked { r.state = State::Ready; }
        Send::Sent
    }
    pub(crate) fn receive(&mut self) -> Receive {
        let Some(id) = self.current else { return Receive::Denied; };
        let i = id.0 as usize;
        let Some(sender) = self.tasks[i].allowed else { return Receive::Denied; };
        let sender_exited = self.tasks[sender.0 as usize].state == State::Exited;
        let r = &mut self.tasks[i];
        if r.len != 0 {
            let Some(m) = r.queue[r.head].take() else { return Receive::Denied; };
            r.head = (r.head+1)%DEPTH;
            r.len -= 1;
            return Receive::Message(m);
        }
        if sender_exited { return Receive::Denied; }
        r.state = State::Blocked;
        self.current = None;
        Receive::Blocked
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    fn pair() -> (Runtime, TaskId, TaskId) {
        let mut r = Runtime::new();
        let receiver = r.spawn().unwrap();
        let sender = r.spawn().unwrap();
        assert!(r.bind(receiver,sender));
        (r,receiver,sender)
    }
    #[test] fn round_robin_and_no_double_dispatch() {
        let (mut r,a,b)=pair();
        for _ in 0..8 {
            assert_eq!(r.dispatch(),Some(a)); assert_eq!(r.dispatch(),None);
            assert!(r.yield_now());
            assert_eq!(r.dispatch(),Some(b)); assert!(r.yield_now());
        }
    }
    #[test] fn block_wake_and_sender_identity() {
        let (mut r,a,b)=pair();
        assert_eq!(r.dispatch(),Some(a)); assert_eq!(r.receive(),Receive::Blocked);
        assert_eq!(r.dispatch(),Some(b)); assert_eq!(r.send(a,42),Send::Sent);
        assert!(r.yield_now()); assert_eq!(r.dispatch(),Some(a));
        assert_eq!(r.receive(),Receive::Message(Message{sender:b,value:42}));
    }
    #[test] fn fifo_backpressure_and_wraparound() {
        let (mut r,a,b)=pair();
        assert_eq!(r.dispatch(),Some(a)); assert_eq!(r.receive(),Receive::Blocked);
        assert_eq!(r.dispatch(),Some(b));
        for n in 0..4 { assert_eq!(r.send(a,n),Send::Sent); }
        assert_eq!(r.send(a,99),Send::Full); assert!(r.yield_now());
        assert_eq!(r.dispatch(),Some(a));
        for n in 0..2 { assert_eq!(r.receive(),Receive::Message(Message{sender:b,value:n})); }
        assert!(r.yield_now()); assert_eq!(r.dispatch(),Some(b));
        for n in 4..6 { assert_eq!(r.send(a,n),Send::Sent); }
        assert!(r.exit()); assert_eq!(r.dispatch(),Some(a));
        for n in 2..6 { assert_eq!(r.receive(),Receive::Message(Message{sender:b,value:n})); }
        assert_eq!(r.receive(),Receive::Denied); assert!(r.exit()); assert_eq!(r.dispatch(),None);
    }
    #[test] fn acl_and_closed_endpoint() {
        let (mut r,a,b)=pair(); let c=r.spawn().unwrap();
        assert!(!r.bind(a,c)); assert_eq!(r.send(a,0),Send::Denied);
        assert_eq!(r.dispatch(),Some(a)); assert_eq!(r.send(b,0),Send::Denied);
        assert!(r.exit()); assert_eq!(r.dispatch(),Some(b)); assert_eq!(r.send(a,1),Send::Denied);
        assert!(r.exit()); assert_eq!(r.dispatch(),Some(c)); assert_eq!(r.send(a,2),Send::Denied);
        assert_eq!(r.receive(),Receive::Denied);
    }
    #[test] fn unauthorized_live_sender_and_no_provision_while_running() {
        let mut r=Runtime::new(); let a=r.spawn().unwrap(); let c=r.spawn().unwrap();
        let b=r.spawn().unwrap(); assert!(r.bind(a,b));
        assert_eq!(r.dispatch(),Some(a)); assert_eq!(r.receive(),Receive::Blocked);
        assert_eq!(r.dispatch(),Some(c)); assert_eq!(r.send(a,99),Send::Denied);
        assert_eq!(r.spawn(),None); assert!(!r.bind(c,b)); assert!(r.exit());
        assert_eq!(r.dispatch(),Some(b)); assert_eq!(r.send(a,7),Send::Sent);
    }
    #[test] fn exit_wakes_blocked_peer_and_ids_never_reused() {
        let (mut r,a,b)=pair(); assert_eq!(r.dispatch(),Some(a));
        assert_eq!(r.receive(),Receive::Blocked); assert_eq!(r.dispatch(),Some(b));
        assert!(r.exit()); assert_eq!(r.dispatch(),Some(a)); assert_eq!(r.receive(),Receive::Denied);
        assert!(r.exit());
        for i in 2..TASKS { assert_eq!(r.spawn(),Some(TaskId(i as u8))); }
        assert_eq!(r.spawn(),None);
    }
    #[test] fn no_runnable_tasks_and_invalid_id() {
        let mut r=Runtime::new(); assert_eq!(r.dispatch(),None);
        assert!(!r.exit()); assert!(!r.yield_now()); assert_eq!(r.receive(),Receive::Denied);
        assert!(!r.bind(TaskId(255),TaskId(0)));
        let a=r.spawn().unwrap(); assert_eq!(r.dispatch(),Some(a));
        assert_eq!(r.send(TaskId(255),1),Send::Denied);
    }
}
