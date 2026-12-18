# Frontend

React 19 + TypeScript + Vite single-page app for IP Radar.

## Stack

- React and React DOM with the React compiler-era Vite plugin
- TypeScript with `tsc -b` for build-time checks
- Tailwind CSS v4 via `@tailwindcss/postcss`, with `shadcn` and `@base-ui/react` components
- vitest with jsdom, Testing Library, and `jest-dom` matchers
- ESLint with `typescript-eslint` and the React hooks and refresh plugins

## Commands

Run all commands from `frontend/`:

- `npm run dev` — start the Vite dev server.
- `npm run build` — type-check with `tsc -b`, then build for production.
- `npm run preview` — serve the production build locally.
- `npm run lint` — lint with ESLint.
- `npm test` — run all tests once with vitest.
- `npm run test:watch` — run vitest in watch mode.

## Tests

Tests live next to the code they cover as `*.test.tsx` and `*.test.ts` files, and render through Testing Library in jsdom. Run a single file with `npx vitest run src/tasks/TaskProvider.test.tsx`, replacing the path with the file you want.
