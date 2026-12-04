import Layout from "./Layout";
import LookupView from "./LookupView";

// Admin split + 公开数据源页退役:管理台(/admin)走独立文档,数据源
// 管理只在管理台内 —— 公开壳只剩 lookup。#845 起壳顶的单 tab 导航退役,
// hash 路由(旧 Page/navigate)没了消费方,一并删除;#/xxx 深链直接落
// lookup(App.test.tsx 钉住此契约)。
export default function App() {
  return (
    <Layout>
      <LookupView />
    </Layout>
  );
}
