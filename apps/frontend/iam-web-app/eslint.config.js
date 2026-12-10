import js from '@eslint/js'
import globals from 'globals'
import reactHooks from 'eslint-plugin-react-hooks'
import reactRefresh from 'eslint-plugin-react-refresh'
import tseslint from 'typescript-eslint'
import { defineConfig, globalIgnores } from 'eslint/config'

export default defineConfig([
  globalIgnores(['dist']),
  {
    files: ['**/*.{ts,tsx}'],
    extends: [
      js.configs.recommended,
      tseslint.configs.recommended,
      reactHooks.configs.flat.recommended,
      reactRefresh.configs.vite,
    ],
    languageOptions: {
      ecmaVersion: 2020,
      globals: globals.browser,
    },
    rules: {
      // Story #97: the app reaches identity only through src/identity (the
      // identity interface plus standard OIDC), never an engine's SDK.
      'no-restricted-imports': ['error', {
        patterns: [{
          group: ['keycloak-js', '@react-keycloak/*', 'keycloak-*'],
          message: 'Use src/identity: the app must not depend on which identity engine runs (ADR 0002).',
        }],
      }],
    },
  },
])
