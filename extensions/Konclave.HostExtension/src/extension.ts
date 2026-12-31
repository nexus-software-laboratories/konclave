import { joinSession } from '@github/copilot-sdk/extension';
import { bootExtension, createProcessController, createStderrDiagnostics } from './runtime.js';

// Copilot waits for module evaluation, but hook approval can require an interactive
// session. Keep a single join in flight without making import wait for that approval.
const diagnostics = createStderrDiagnostics();
const processController = createProcessController();
void bootExtension({
  diagnostics,
  joinSession,
  processController,
}).catch(() => {
  diagnostics.error('Konclave extension initialization failed.');
  processController.setExitCode(1);
});
