#include "Common.h"

namespace Testing
{
    struct DllLoadData
    {
        bool initialized = false;
        bool deinitialized = false;
        bool static_initialized = false;
        bool static_thread_initialized = false;
        bool static_func_initialized = false;
        bool seh_internal = false;
        bool seh_external = false;
        bool ceh_internal = false;
        bool ceh_external = false;
        bool ceh_uncaught = false;
    };

    TEST_CLASS( ManualMapping )
    {
    public:
        TEST_CLASS_INITIALIZE( Initialize )
        {
            nativeMods.emplace( L"combase.dll" );
            nativeMods.emplace( L"user32.dll" );

            modList.emplace( L"windows.storage.dll" );
            modList.emplace( L"shell32.dll" );
            modList.emplace( L"shlwapi.dll" );
        }

        TEST_METHOD_CLEANUP( Cleanup )
        {
            _proc.Terminate();
        }

        static LoadData MapCallback( CallbackType type, void* /*context*/, Process& /*process*/, const ModuleData& modInfo )
        {
            if (type == PreCallback)
            {
                if (nativeMods.count( modInfo.name ))
                    return LoadData( MT_Native, Ldr_None );
            }
            else
            {
                if (modList.count( modInfo.name ))
                    return LoadData( MT_Default, Ldr_ModList );
            }

            return LoadData( MT_Default, Ldr_None );
        };

        TEST_METHOD( FromFile32 )
        {
            MapFromFile( GetTestHelperHost32(), GetTestHelperDll32() );
        }

        TEST_METHOD( FromFile64 )
        {
            MapFromFile( GetTestHelperHost64(), GetTestHelperDll64() );
        }
 
        TEST_METHOD( FromMemory32 )
        {
            MapFromMemory( GetTestHelperHost32(), GetTestHelperDll32() );
        }

        TEST_METHOD( FromMemory64 )
        {
            MapFromMemory( GetTestHelperHost64(), GetTestHelperDll64() );
        }

        // A stable, unpatched prefix of MExcept::_handler64: the CreateVEH stub only rewrites the
        // 0xDEADBEEF... module-table placeholders that come after it, so this run is a reliable
        // signature of a registered x64 vectored handler in the target. The 0x63 0x73 0x6D 0xE0
        // bytes are the 'msc'|0xE0000000 exception-code compare, which makes the run distinctive.
        TEST_METHOD( OneHandlerPerMMap64 )
        {
            OneVEHPerMMap( GetTestHelperHost64(), GetTestHelperDll64(), {
                0x48, 0x83, 0xEC, 0x08, 0x48, 0x8B, 0x01, 0x4C, 0x8B, 0xD9, 0x81, 0x38, 0x63, 0x73, 0x6D, 0xE0,
                0x0F, 0x85, 0x7C, 0x00, 0x00, 0x00, 0x48, 0x89, 0x1C, 0x24, 0x45, 0x33, 0xC9
            } );
        }

        // A stable, unpatched run from MExcept::_handler32 (the two fs-segment reads and the PEB
        // access), located past the 0xDEADDA7A / 0xDEADC0D2 placeholders the stub rewrites.
        TEST_METHOD( OneHandlerPerMMap32 )
        {
            OneVEHPerMMap( GetTestHelperHost32(), GetTestHelperDll32(), {
                0x64, 0x8B, 0x1D, 0x00, 0x00, 0x00, 0x00, 0x64, 0x8B, 0x0D, 0x30, 0x00, 0x00, 0x00,
                0x89, 0x5D, 0xF8, 0x8B, 0x81, 0xA4, 0x00, 0x00, 0x00, 0x83, 0xF8, 0x06
            } );
        }

    private:
        void MapFromFile( const std::wstring& hostPath, const std::wstring& dllPath )
        {
            Process& proc = _proc;
            // Initialize through a separate thread while the main thread stays suspended.
            NTSTATUS status = proc.CreateAndAttach( hostPath, true, false );
            AssertEx::NtSuccess( status );
            AssertEx::NtSuccess( proc.EnsureInit() );

            auto image = proc.mmap().MapImage( dllPath, ManualImports, &MapCallback );
            AssertEx::NtSuccess( image.status );
            AssertEx::IsNotNull( image.result().get(), L"Mapped image" );

            auto g_loadDataPtr = proc.modules().GetExport( image.result(), "g_LoadData" );
            AssertEx::NtSuccess( g_loadDataPtr.status );
            AssertEx::IsNotZero( g_loadDataPtr->procAddress, L"g_LoadData export" );

            auto g_loadData = proc.memory().Read<DllLoadData>( g_loadDataPtr->procAddress );
            AssertEx::NtSuccess( g_loadData.status );

            ValidateDllLoad( g_loadData.result() );

            // The helper DLL has static TLS, so unmapping includes the loader TLS release step
            AssertEx::NtSuccess( proc.mmap().UnmapAllModules() );
        }

        void MapFromMemory( const std::wstring& hostPath, const std::wstring& dllPath )
        {
            auto[buf, size] = GetFileData( dllPath );
            AssertEx::IsNotZero( size );

            Process& proc = _proc;
            NTSTATUS status = proc.CreateAndAttach( hostPath, true, false );
            AssertEx::NtSuccess( status );
            AssertEx::NtSuccess( proc.EnsureInit() );

            auto image = proc.mmap().MapImage( size, buf.get(), false, ManualImports, &MapCallback );
            AssertEx::NtSuccess( image.status );
            AssertEx::IsNotNull( image.result().get(), L"Mapped image" );

            auto g_loadDataPtr = proc.modules().GetExport( image.result(), "g_LoadData" );
            AssertEx::NtSuccess( g_loadDataPtr.status );
            AssertEx::IsNotZero( g_loadDataPtr->procAddress, L"g_LoadData export" );

            auto g_loadData = proc.memory().Read<DllLoadData>( g_loadDataPtr->procAddress );
            AssertEx::NtSuccess( g_loadData.status );

            ValidateDllLoad( g_loadData.result() );
        }

        // Map the same image twice as two independent top-level images on one MMap (ForceRemap
        // skips the already-mapped check). Each would register the vectored handler on its own (x86
        // always; x64 only when inverted-function-table insertion fails), so the fix must leave at
        // most one shared handler and none after unmap. The handler code is the only copy of
        // 'handlerSig' in the target, so counting it counts the registered handlers.
        // If this build gives the images exception support without a VEH (an x64 image whose
        // inverted-function-table insertion succeeds registers none), the scan finds zero, which the
        // "at most one" assertion still accepts; the fix is then exercised only on the x86 target.
        void OneVEHPerMMap( const std::wstring& hostPath, const std::wstring& dllPath, std::vector<uint8_t> handlerSig )
        {
            Process& proc = _proc;
            AssertEx::NtSuccess( proc.CreateAndAttach( hostPath, true, false ) );
            AssertEx::NtSuccess( proc.EnsureInit() );

            auto first = proc.mmap().MapImage( dllPath, ManualImports | ForceRemap, &MapCallback );
            AssertEx::NtSuccess( first.status );
            AssertEx::IsNotNull( first.result().get(), L"First mapped image" );

            auto second = proc.mmap().MapImage( dllPath, ManualImports | ForceRemap, &MapCallback );
            AssertEx::NtSuccess( second.status );
            AssertEx::IsNotNull( second.result().get(), L"Second mapped image" );

            PatternSearch sig( handlerSig );
            std::vector<ptr_t> hits;
            sig.SearchRemoteWhole( proc, false, 0, hits );

            // At most one shared handler for the whole MMap, no matter how many images need it.
            // Zero means this build gave the images exception support without a VEH (an x64 image
            // whose inverted-function-table insertion succeeds registers none); the invariant holds
            // either way. The buggy per-image registration leaves two here.
            Logger::WriteMessage( (L"VEH handlers found while two images are mapped: "
                + std::to_wstring( hits.size() ) + L"\n").c_str() );
            std::wstring mapped = L"at most one shared VEH handler while mapped, found "
                + std::to_wstring( hits.size() );
            AssertEx::IsTrue( hits.size() <= 1, mapped.c_str() );

            AssertEx::NtSuccess( proc.mmap().UnmapAllModules() );

            hits.clear();
            sig.SearchRemoteWhole( proc, false, 0, hits );
            std::wstring unmapped = L"no VEH handler left registered after unmap, found "
                + std::to_wstring( hits.size() );
            AssertEx::IsTrue( hits.empty(), unmapped.c_str() );
        }

        void ValidateDllLoad( const DllLoadData& data )
        {
            AssertEx::IsTrue( data.initialized, L"initialized" );
            AssertEx::IsFalse( data.deinitialized, L"deinitialized" );
            AssertEx::IsTrue( data.static_initialized, L"static_initialized" );
            AssertEx::IsTrue( data.static_thread_initialized, L"static_thread_initialized" );
            AssertEx::IsTrue( data.static_func_initialized, L"static_func_initialized" );
            AssertEx::IsFalse( data.seh_internal, L"seh_internal" );
            AssertEx::IsTrue( data.seh_external, L"seh_external" );
            AssertEx::IsFalse( data.ceh_internal, L"ceh_internal" );
            AssertEx::IsTrue( data.ceh_external, L"ceh_external" );
            AssertEx::IsFalse( data.ceh_uncaught, L"ceh_uncaught" );
        }

        std::pair<std::unique_ptr<uint8_t[]>, uint32_t> GetFileData( const std::wstring& path )
        {
            auto hFile = Handle( CreateFileW( path.c_str(), FILE_GENERIC_READ, 0x7, nullptr, OPEN_EXISTING, 0, nullptr ) );
            if (hFile)
            {
                uint32_t size = GetFileSize( hFile, nullptr );
                auto buf = std::make_unique<uint8_t[]>( size );

                DWORD bytes = 0;
                if (ReadFile( hFile, buf.get(), size, &bytes, nullptr ))
                    return std::make_pair( std::move( buf ), size );
            }

            return std::pair<std::unique_ptr<uint8_t[]>, uint32_t>();
        }

    private:
        Process _proc;
        static inline std::set<std::wstring> nativeMods, modList;
    };
}
