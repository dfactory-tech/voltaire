/**
 * Minimal tracer: collect all LOG* events (no stopCollecting).
 * Used to detect UserOperationRevertReason during full bundle simulation.
 */
{
    logs: [],
    fault(log, _db) {},
    result(_ctx, _db) {
        return { logs: this.logs };
    },
    step(log, _db) {
        const opcode = log.op.toString();
        if (opcode.startsWith('LOG')) {
            const count = parseInt(opcode.substring(3));
            const ofs = parseInt(log.stack.peek(0).toString());
            const len = parseInt(log.stack.peek(1).toString());
            const topics = [];
            for (let i = 0; i < count; i++) {
                topics.push('0x' + log.stack.peek(2 + i).toString(16));
            }
            const data = toHex(log.memory.slice(ofs, ofs + len));
            this.logs.push({ topics, data });
        }
    }
}

