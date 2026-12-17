// tick-ms.mjs — 测试助手:忙等一毫秒(评审-1309 问题 3:终态写落写入时刻=#1310,new
// Date().toISOString() 毫秒精度,同毫秒两次写 updated_at 相等会让「重入落新钟」类断言
// 间歇性误判;机器快慢都可能同毫秒)。只测面使用,不进实现。
export function tickMs() {
  const t = Date.now();
  while (Date.now() === t) { /* 自旋过毫秒 */ }
}
