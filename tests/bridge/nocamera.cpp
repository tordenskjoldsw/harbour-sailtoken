// The sync tests have no camera: what the Authenticator uses of the
// FrameScanner, finding nothing.
#include "framescanner.h"

CorePending FrameScanner::takePending()
{
    return CorePending();
}

CoreImport FrameScanner::takeImport()
{
    return CoreImport();
}
