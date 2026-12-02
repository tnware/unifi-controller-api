/// <reference path="../.astro/types.d.ts" />

declare module 'virtual:starlight-pydocs/context' {
  const context: import('starlight-pydocs/render').RenderScope['context'];
  export default context;
}
