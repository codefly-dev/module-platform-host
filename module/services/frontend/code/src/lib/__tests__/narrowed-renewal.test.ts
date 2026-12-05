import { expect, it, vi } from "vitest";
import { personInput, renewWhileActive } from "../narrowed-renewal";

it("renews an active session when its deadline falls between whole timer ticks", async () => {
	vi.useFakeTimers();
	const bearer = `h.${btoa(JSON.stringify({ iat: 0, exp: 300 }))}.s`;
	const reopen = vi.fn(async () => {});
	const input = personInput();
	const unlisten = input.listen();
	const stop = renewWhileActive(
		bearer,
		{ at: performance.now() - 0.5, since: Date.now() },
		input,
		reopen,
	);
	try {
		const event = new Event("pointerdown");
		Object.defineProperty(event, "isTrusted", { value: true });
		window.dispatchEvent(event);
		await vi.advanceTimersByTimeAsync(239_999);
		expect(reopen).not.toHaveBeenCalled();
		await vi.advanceTimersByTimeAsync(1);
		expect(reopen).toHaveBeenCalledOnce();
	} finally {
		stop();
		unlisten();
		vi.useRealTimers();
	}
});
