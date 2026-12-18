# Frontend

React 19 + TypeScript + Vite app for IP Radar, with two entry pages: the public shell (`index.html`) and the admin console (`admin.html`).

## Stack

- React and React DOM with `@vitejs/plugin-react`
- TypeScript with `tsc -b` for build-time checks
- Tailwind CSS v4 via `@tailwindcss/postcss`, with `shadcn` and `@base-ui/react` components
- vitest with jsdom, Testing Library, and `jest-dom` matchers
- ESLint with `typescript-eslint` and the React hooks and refresh plugins

## Commands

Run all commands from `frontend/`:

- `npm run dev`: start the Vite dev server.
- `npm run build`: type-check with `tsc -b`, then build for production.
- `npm run preview`: serve the production build locally.
- `npm run lint`: lint with ESLint.
- `npm test`: run all tests once with vitest.
- `npm run test:watch`: run vitest in watch mode.

## Tests

Tests live in `__tests__/` folders beside the source they cover (a few sit next to the file), as `*.test.ts` or `*.test.tsx` files. vitest runs them in jsdom. Run a single file with `npx vitest run src/tasks/__tests__/TaskProvider.test.tsx`, replacing the path with the file you want.
