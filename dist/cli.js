#!/usr/bin/env node
import { startStdioServer } from './server.js';

const defaultBaseUrl = process.env.CRA_SWITCH_URL || 'https://craswitch.dev';

startStdioServer({
  defaultBaseUrl,
});
