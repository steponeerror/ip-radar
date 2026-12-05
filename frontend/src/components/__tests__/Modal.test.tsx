import { describe, it, expect, vi } from "vitest";
import { screen, fireEvent, waitFor } from "@testing-library/react";
import { useState } from "react";
import userEvent from "@testing-library/user-event";
import { renderWithI18n } from "../../test/i18nTestUtils";
import { Modal } from "../Modal";

describe("Modal", () => {
  it("renders title and children when open", () => {
    // Base UI 1.8 不再输出 aria-modal:模态性改由外层元素 aria-hidden+inert 表达,断言该等价语义
    const { container } = renderWithI18n(
      <Modal open={true} title="Done" onClose={() => {}}>
        <p>body text</p>
      </Modal>,
    );
    expect(container).toHaveAttribute("aria-hidden", "true");
    expect(screen.getByRole("dialog")).toBeInTheDocument();
    expect(screen.getByText("Done")).toBeInTheDocument();
    expect(screen.getByText("body text")).toBeInTheDocument();
    // 标题关联成立: DialogTitle 经 aria-labelledby 成为 dialog 的可访问名
    expect(screen.getByRole("dialog", { name: "Done" })).toBeInTheDocument();
  });

  it("renders nothing when closed", () => {
    renderWithI18n(
      <Modal open={false} title="Done" onClose={() => {}}>
        <p>body</p>
      </Modal>,
    );
    expect(screen.queryByRole("dialog")).toBeNull();
  });

  it("calls onClose when Esc is pressed", () => {
    const onClose = vi.fn();
    renderWithI18n(
      <Modal open={true} title="Done" onClose={onClose}>
        <p>body</p>
      </Modal>,
    );
    fireEvent.keyDown(document, { key: "Escape" });
    expect(onClose).toHaveBeenCalledTimes(1);
  });

  // 修批 P2-4(#893 评审):Esc 关闭在 initialFocus="title" 形态下也成立
  // (三处危险确认框的真实形态:焦点先落标题再按 Esc)
  it("calls onClose when Esc is pressed with initialFocus=title", async () => {
    const onClose = vi.fn();
    renderWithI18n(
      <Modal open={true} title="Done" onClose={onClose} initialFocus="title">
        <p>body</p>
      </Modal>,
    );
    await waitFor(() => expect(document.activeElement).toBe(screen.getByRole("heading")));
    fireEvent.keyDown(document, { key: "Escape" });
    expect(onClose).toHaveBeenCalledTimes(1);
  });

  it("calls onClose when the backdrop is clicked", async () => {
    const user = userEvent.setup();
    const onClose = vi.fn();
    renderWithI18n(
      <Modal open={true} title="Done" onClose={onClose}>
        <p>body</p>
      </Modal>,
    );
    // portal 渲染后遮罩与面板同级挂在 body 下;点击遮罩(data-slot=dialog-overlay)即外点关闭
    const overlay = document.querySelector('[data-slot="dialog-overlay"]');
    expect(overlay).not.toBeNull();
    await user.click(overlay!);
    expect(onClose).toHaveBeenCalledTimes(1);
  });

  it("does NOT call onClose when the panel is clicked", () => {
    const onClose = vi.fn();
    renderWithI18n(
      <Modal open={true} title="Done" onClose={onClose}>
        <p>body</p>
      </Modal>,
    );
    fireEvent.click(screen.getByRole("dialog"));
    expect(onClose).not.toHaveBeenCalled();
  });

  it("calls onClose when the close button is clicked", () => {
    const onClose = vi.fn();
    renderWithI18n(
      <Modal open={true} title="Done" onClose={onClose}>
        <p>body</p>
      </Modal>,
    );
    fireEvent.click(screen.getByRole("button", { name: "Close" }));
    expect(onClose).toHaveBeenCalledTimes(1);
  });

  // #839 B1:缺省关闭钮是描边次按钮,不再无条件实心绿——有主操作的弹窗
  // (创建密钥/保存源集合)不再出现上下两颗实心绿
  it("default close button is an outline secondary, not solid primary (#839 B1)", () => {
    renderWithI18n(
      <Modal open={true} title="Done" onClose={() => {}}>
        <p>body</p>
      </Modal>,
    );
    const close = screen.getByRole("button", { name: "Close" });
    expect(close.className).not.toContain("bg-emerald-500");
    expect(close.className).toContain("border-zinc-700");
  });

  // #839 B2:initialFocus="title" 时初始焦点落标题,不落 children 里的
  // 破坏性按钮(危险确认框回车即删的事故面;标题拿焦后 Enter 不触发任何动作)
  it("initialFocus=title lands on the title, not on a child destructive button (#839 B2)", async () => {
    renderWithI18n(
      <Modal open={true} title="Remove channel?" onClose={() => {}} initialFocus="title">
        <button type="button">Remove</button>
      </Modal>,
    );
    const title = screen.getByText("Remove channel?");
    const destructive = screen.getByRole("button", { name: "Remove" });
    // Base UI 授焦是挂载后的异步动作,等它落定再断言
    await waitFor(() => expect(document.activeElement).toBe(title));
    expect(document.activeElement).not.toBe(destructive);
  });

  it("restores focus to the trigger element on close", async () => {
    const user = userEvent.setup();

    function Harness() {
      const [open, setOpen] = useState(false);
      return (
        <>
          <button onClick={() => setOpen(true)}>open modal</button>
          <Modal open={open} title="Test" onClose={() => setOpen(false)}>
            <p>body</p>
          </Modal>
        </>
      );
    }
    renderWithI18n(<Harness />);

    const trigger = screen.getByRole("button", { name: "open modal" });
    // focus the trigger, THEN open — so the Modal's effect captures it as triggerRef
    trigger.focus();
    expect(document.activeElement).toBe(trigger);

    await user.click(trigger); // opens modal; effect runs, captures trigger
    // focus has moved into the dialog (async, Base UI defers to after mount)
    await waitFor(() => expect(document.activeElement).not.toBe(trigger));

    await user.keyboard("{Escape}"); // closes modal; cleanup runs, restores focus
    await waitFor(() => expect(document.activeElement).toBe(trigger));
  });

  // 修批 P2-4(#893 评审):回焦在 initialFocus="title" 形态下也成立——
  // 回焦只看打开前的活动元素(FloatingFocusManager returnFocus),与初始
  // 焦点落点无关;这条钉住「标题拿过焦后关闭仍回触发钮」
  it("restores focus to the trigger on close with initialFocus=title", async () => {
    const user = userEvent.setup();

    function Harness() {
      const [open, setOpen] = useState(false);
      return (
        <>
          <button onClick={() => setOpen(true)}>open modal</button>
          <Modal open={open} title="Test" onClose={() => setOpen(false)} initialFocus="title">
            <p>body</p>
          </Modal>
        </>
      );
    }
    renderWithI18n(<Harness />);

    const trigger = screen.getByRole("button", { name: "open modal" });
    trigger.focus();
    await user.click(trigger);
    // 焦点先落标题(危险确认框形态),关闭后回触发钮
    await waitFor(() => expect(document.activeElement).toBe(screen.getByRole("heading")));
    await user.keyboard("{Escape}");
    await waitFor(() => expect(document.activeElement).toBe(trigger));
  });

  it("wraps Tab focus within the dialog", async () => {
    const user = userEvent.setup();

    renderWithI18n(
      <Modal open={true} title="Done" onClose={() => {}}>
        <button type="button">First button</button>
        <button type="button">Last button</button>
      </Modal>,
    );

    const buttons = screen.getAllByRole("button");
    // DOM order: child buttons first, then close button
    // buttons[0] = first child button, buttons[1] = last child button, buttons[2] = close button
    const firstChildButton = buttons[0];
    const lastChildButton = buttons[1];
    const closeButton = buttons[2];

    // Base UI opens by focusing the first tabbable element (async, after mount)
    await waitFor(() => expect(document.activeElement).toBe(firstChildButton));

    // Tab forward: first child button → last child button
    await user.tab();
    expect(document.activeElement).toBe(lastChildButton);

    // Tab forward: last child button → close button
    await user.tab();
    expect(document.activeElement).toBe(closeButton);

    // Tab forward: at last focusable (close button), trap wraps to first
    // (Base UI 经焦点守卫重定向,是异步的,用 waitFor 等待落点)
    await user.tab();
    await waitFor(() => expect(document.activeElement).toBe(firstChildButton));

    // Tab backward (Shift+Tab): at first focusable, trap wraps to last
    await user.tab({ shift: true });
    await waitFor(() => expect(document.activeElement).toBe(closeButton));
  });
});
