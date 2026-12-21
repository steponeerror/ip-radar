import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { fireEvent, screen } from "@testing-library/react";
import { FileUpload } from "../FileUpload";
import { renderWithI18n } from "../../test/i18nTestUtils";

// U2:拖放并发守卫 + #846 M1 拒绝原因就地显示——每条错误路径都钉
// 「提示行(role=alert)在 DOM + 文案两语 + window.alert 桩零调用」:
//   - loading 态:drop 被拦 + busy 提示行(zh/en);change 被拦(handler 层)
//   - disabled 态:drop 被拦且静默(提示归 WarmupBanner)
//   - 空闲态:类型/大小拒绝给「下一步」提示;放行路径清掉残留错误行

let alertSpy: ReturnType<typeof vi.spyOn>;

beforeEach(() => {
  alertSpy = vi.spyOn(window, "alert").mockImplementation(() => {});
});
afterEach(() => {
  alertSpy.mockRestore();
});

const txtFile = () => new File(["1.2.3.4\n"], "ips.txt", { type: "text/plain" });
const exeFile = () => new File(["x"], "ips.exe", { type: "application/octet-stream" });
// 帽值(#1740 收到 16MB)真缓冲太重,size 只被 handler 读——桩掉即可;桩值 51MB 在 16MB 帽下仍被拒,断言照常
const bigFile = () => {
  const f = new File(["x"], "big.txt", { type: "text/plain" });
  Object.defineProperty(f, "size", { value: 51 * 1024 * 1024 });
  return f;
};
// onDrop 挂在最外层拖放区 div 上
const dropZone = (container: HTMLElement) => container.firstElementChild as HTMLElement;
// label+input 常驻 DOM(loading 时整体 hidden),handler 层守卫真实可达
const fileInput = (container: HTMLElement) =>
  container.querySelector('input[type="file"]') as HTMLInputElement;

describe("FileUpload U2 concurrent guard", () => {
  it("loading 态拖放被拦:不触发 onUpload,zh 提示行显「查询进行中，请稍候」", () => {
    const onUpload = vi.fn();
    const { container } = renderWithI18n(
      <FileUpload onUpload={onUpload} loading progress={null} />,
      { locale: "zh-CN" },
    );
    fireEvent.drop(dropZone(container), { dataTransfer: { files: [txtFile()] } });
    expect(onUpload).not.toHaveBeenCalled();
    expect(screen.getByRole("alert")).toHaveTextContent("查询进行中，请稍候");
    expect(alertSpy).not.toHaveBeenCalled();
  });

  it("loading 态拖放被拦:en 同键对称「A lookup is in progress, please wait」", () => {
    const onUpload = vi.fn();
    const { container } = renderWithI18n(
      <FileUpload onUpload={onUpload} loading progress={{ done: 1, total: 3 }} />,
    );
    fireEvent.drop(dropZone(container), { dataTransfer: { files: [txtFile()] } });
    expect(onUpload).not.toHaveBeenCalled();
    expect(screen.getByRole("alert")).toHaveTextContent("A lookup is in progress, please wait");
    expect(alertSpy).not.toHaveBeenCalled();
  });

  it("loading 态点选被拦:input 常驻且 disabled,change 带文件也不上抛", () => {
    const onUpload = vi.fn();
    const { container } = renderWithI18n(
      <FileUpload onUpload={onUpload} loading progress={null} />,
    );
    const input = fileInput(container);
    expect(input).not.toBeNull();
    expect(input).toBeDisabled(); // input disabled 与 handler 守卫吃同一 blocked 谓词
    fireEvent.change(input, { target: { files: [txtFile()] } });
    expect(onUpload).not.toHaveBeenCalled();
    expect(alertSpy).not.toHaveBeenCalled();
  });

  it("disabled(warming)拖放被拦且静默:busy 提示行仅 loading,提示归 WarmupBanner", () => {
    const onUpload = vi.fn();
    const { container } = renderWithI18n(
      <FileUpload onUpload={onUpload} loading={false} disabled progress={null} />,
    );
    fireEvent.drop(dropZone(container), { dataTransfer: { files: [txtFile()] } });
    expect(onUpload).not.toHaveBeenCalled();
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
    expect(alertSpy).not.toHaveBeenCalled();
  });

  it("disabled 态点选同拦:change 带文件不上抛", () => {
    const onUpload = vi.fn();
    const { container } = renderWithI18n(
      <FileUpload onUpload={onUpload} loading={false} disabled progress={null} />,
    );
    fireEvent.change(fileInput(container), { target: { files: [txtFile()] } });
    expect(onUpload).not.toHaveBeenCalled();
  });
});

describe("FileUpload #846 M1 in-panel rejection rows", () => {
  it("类型拒绝(zh):role=alert 显原因 + 下一步提示,alert 桩零调用", () => {
    const onUpload = vi.fn();
    const { container } = renderWithI18n(
      <FileUpload onUpload={onUpload} loading={false} progress={null} />,
      { locale: "zh-CN" },
    );
    fireEvent.drop(dropZone(container), { dataTransfer: { files: [exeFile()] } });
    expect(onUpload).not.toHaveBeenCalled();
    const row = screen.getByRole("alert");
    // #852 评审 P2-2:第一行说事实(带被拒文件名),第二行留下一步
    expect(row).toHaveTextContent("ips.exe 不是 .txt/.csv 文件");
    expect(row).toHaveTextContent("换一个 .txt 或 .csv 文件再试");
    expect(alertSpy).not.toHaveBeenCalled();
  });

  it("类型拒绝(en):同键对称 + 下一步提示", () => {
    const onUpload = vi.fn();
    const { container } = renderWithI18n(
      <FileUpload onUpload={onUpload} loading={false} progress={null} />,
    );
    fireEvent.drop(dropZone(container), { dataTransfer: { files: [exeFile()] } });
    const row = screen.getByRole("alert");
    expect(row).toHaveTextContent("ips.exe is not a .txt/.csv file");
    expect(row).toHaveTextContent("Try a .txt or .csv file");
    expect(alertSpy).not.toHaveBeenCalled();
  });

  it("大小拒绝(zh):16MB 上限 + 下一步提示", () => {
    const onUpload = vi.fn();
    const { container } = renderWithI18n(
      <FileUpload onUpload={onUpload} loading={false} progress={null} />,
      { locale: "zh-CN" },
    );
    fireEvent.drop(dropZone(container), { dataTransfer: { files: [bigFile()] } });
    expect(onUpload).not.toHaveBeenCalled();
    const row = screen.getByRole("alert");
    expect(row).toHaveTextContent("文件超过 16MB 限制");
    expect(row).toHaveTextContent("换一个 16MB 以内的文件再试");
    expect(alertSpy).not.toHaveBeenCalled();
  });

  it("拒绝后再放行:成功提交清掉残留错误行", () => {
    const onUpload = vi.fn();
    const { container } = renderWithI18n(
      <FileUpload onUpload={onUpload} loading={false} progress={null} />,
    );
    fireEvent.drop(dropZone(container), { dataTransfer: { files: [exeFile()] } });
    expect(screen.getByRole("alert")).toBeInTheDocument();
    fireEvent.drop(dropZone(container), { dataTransfer: { files: [txtFile()] } });
    expect(onUpload).toHaveBeenCalledTimes(1);
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
    expect(alertSpy).not.toHaveBeenCalled();
  });

  // #852 评审 P2-7:点选路径(handleChange)的清残留没有用例,补
  it("点选路径同清残留:先类型拒绝,再点选合法文件,错误行清掉", () => {
    const onUpload = vi.fn();
    const { container } = renderWithI18n(
      <FileUpload onUpload={onUpload} loading={false} progress={null} />,
    );
    fireEvent.drop(dropZone(container), { dataTransfer: { files: [exeFile()] } });
    expect(screen.getByRole("alert")).toBeInTheDocument();
    fireEvent.change(fileInput(container), { target: { files: [txtFile()] } });
    expect(onUpload).toHaveBeenCalledTimes(1);
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
  });

  // #852 评审 P1-2:busy 行随查询结束清掉——组件常驻,不清会留失实文案
  it("busy 行不残留:loading 态 drop 后查询结束(loading=false),提示行清掉", () => {
    const onUpload = vi.fn();
    const { container, rerender } = renderWithI18n(
      <FileUpload onUpload={onUpload} loading progress={null} />,
    );
    fireEvent.drop(dropZone(container), { dataTransfer: { files: [txtFile()] } });
    expect(screen.getByRole("alert")).toHaveTextContent("A lookup is in progress, please wait");
    rerender(<FileUpload onUpload={onUpload} loading={false} progress={null} />);
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
  });

  it("空闲态拖放/点选放行:守卫不误伤,无错误行", () => {
    const onUpload = vi.fn();
    const { container } = renderWithI18n(
      <FileUpload onUpload={onUpload} loading={false} progress={null} />,
    );
    fireEvent.drop(dropZone(container), { dataTransfer: { files: [txtFile()] } });
    fireEvent.change(fileInput(container), { target: { files: [txtFile()] } });
    expect(onUpload).toHaveBeenCalledTimes(2);
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
    expect(alertSpy).not.toHaveBeenCalled();
  });
});

// --- #854:点选路径与拖放路径同走 validateFile(此前点选零校验,#852 评审范围外观察) ---
describe("FileUpload 点选路径校验(#854 validateFile 统一)", () => {
  it("点选 .exe 被拒:不上抛,提示行带被拒文件名(与拖放同键同规)", () => {
    const onUpload = vi.fn();
    const { container } = renderWithI18n(
      <FileUpload onUpload={onUpload} loading={false} progress={null} />,
      { locale: "zh-CN" },
    );
    fireEvent.change(fileInput(container), { target: { files: [exeFile()] } });
    expect(onUpload).not.toHaveBeenCalled();
    expect(screen.getByRole("alert")).toHaveTextContent("ips.exe 不是 .txt/.csv 文件");
    expect(alertSpy).not.toHaveBeenCalled();
    // #854 评审修批 S-7:被拒后清 input value,重选同一文件能再触发 change
    expect((fileInput(container) as HTMLInputElement).value).toBe("");
  });

  it("点选超 16MB 被拒:不上抛,给「下一步」提示行(与拖放同键同规)", () => {
    const onUpload = vi.fn();
    const { container } = renderWithI18n(
      <FileUpload onUpload={onUpload} loading={false} progress={null} />,
    );
    fireEvent.change(fileInput(container), { target: { files: [bigFile()] } });
    expect(onUpload).not.toHaveBeenCalled();
    expect(screen.getByRole("alert")).toHaveTextContent(/16 ?MB/i);
    expect(alertSpy).not.toHaveBeenCalled();
  });

  it("拖放超限文件后再点选合法文件:拒绝行清掉、放行上抛(同一条 validateFile 出口)", () => {
    const onUpload = vi.fn();
    const { container } = renderWithI18n(
      <FileUpload onUpload={onUpload} loading={false} progress={null} />,
    );
    fireEvent.drop(dropZone(container), { dataTransfer: { files: [exeFile()] } });
    expect(screen.getByRole("alert")).toBeInTheDocument();
    fireEvent.change(fileInput(container), { target: { files: [txtFile()] } });
    expect(onUpload).toHaveBeenCalledTimes(1);
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
  });
});
