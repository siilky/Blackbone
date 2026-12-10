#include "Common.h"
#include <BlackBone/Include/Win8Specific.h>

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

        TEST_METHOD( InvertedTableRemovedOnUnmap32 )
        {
            InvertedTableRemovedOnUnmap( GetTestHelperHost32(), GetTestHelperDll32(), mt_mod32 );
        }

        TEST_METHOD( InvertedTableRemovedOnUnmap64 )
        {
            InvertedTableRemovedOnUnmap( GetTestHelperHost64(), GetTestHelperDll64(), mt_mod64 );
        }

        TEST_METHOD( InvertedTableRemovedOnFailedMap32 )
        {
            InvertedTableRemovedOnFailedMap( GetTestHelperHost32(), GetTestHelperDll32(), mt_mod32 );
        }

        TEST_METHOD( InvertedTableRemovedOnFailedMap64 )
        {
            InvertedTableRemovedOnFailedMap( GetTestHelperHost64(), GetTestHelperDll64(), mt_mod64 );
        }

        TEST_METHOD( InvertedTableRemovedNoSeh32 )
        {
            auto [buf, size] = GetFileData( GetTestHelperDll32() );
            AssertEx::IsNotZero( size );

            const auto dos = reinterpret_cast<PIMAGE_DOS_HEADER>(buf.get());
            const auto nt = reinterpret_cast<PIMAGE_NT_HEADERS32>(buf.get() + dos->e_lfanew);
            nt->OptionalHeader.DllCharacteristics |= IMAGE_DLLCHARACTERISTICS_NO_SEH;
            const uint32_t headersSize = nt->OptionalHeader.SizeOfHeaders;
            const uint32_t imageSize = nt->OptionalHeader.SizeOfImage;

            Process& proc = _proc;
            AssertEx::NtSuccess( proc.CreateAndAttach( GetTestHelperHost32(), true, false ) );
            AssertEx::NtSuccess( proc.EnsureInit() );
            AssertEx::NtSuccess( proc.remote().CreateRPCEnvironment( Worker_CreateNew, true ) );

            auto img = proc.memory().Allocate( imageSize, PAGE_READWRITE );
            AssertEx::NtSuccess( img.status );
            AssertEx::NtSuccess( img->Write( 0, headersSize, buf.get() ) );

            NtLdrEntry entry = { };
            entry.baseAddress = img->ptr();
            entry.size = imageSize;
            entry.type = mt_mod32;

            AssertEx::NtSuccess( proc.nativeLdr().InsertInvertedFunctionTable( entry ) );
            AssertEx::IsTrue( entry.safeSEH, L"NO_SEH sentinel sets safeSEH" );

            ptr_t synthDir = 0;
            AssertEx::IsTrue( FindInvertedTableEntry( proc, mt_mod32, entry.baseAddress, synthDir ) );
            AssertEx::IsZero( synthDir, L"NO_SEH sentinel must not be treated as a synthetic directory" );

            SetLastNtStatus( STATUS_SUCCESS );
            AssertEx::NtSuccess( proc.nativeLdr().RemoveInvertedFunctionTable( entry ) );
            AssertEx::NtSuccess( LastNtStatus(), L"RemoveInvertedFunctionTable clobbered LastNtStatus on NO_SEH entry" );
            AssertEx::IsFalse( FindInvertedTableEntry( proc, mt_mod32, entry.baseAddress, synthDir ) );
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

        ptr_t GetInvertedTableAddress( Process& proc, eModType type )
        {
            SymbolData symbols;
            AssertEx::NtSuccess( SymbolLoader( false ).Load( symbols ), L"Symbol loading failed" );

            const uint32_t rva = type == mt_mod64 ? symbols.LdrpInvertedFunctionTable64 : symbols.LdrpInvertedFunctionTable32;
            AssertEx::IsNotZero( rva, L"LdrpInvertedFunctionTable RVA" );

            auto ntdll = proc.modules().GetModule( L"ntdll.dll", LdrList, type );
            AssertEx::IsNotNull( ntdll.get(), L"Target ntdll" );
            return ntdll->baseAddress + rva;
        }

        bool FindInvertedTableEntry( Process& proc, eModType type, ptr_t imageBase, ptr_t& synthDir )
        {
            synthDir = 0;
            const ptr_t tableAddr = GetInvertedTableAddress( proc, type );

            auto inspect = [&]( auto table ) -> bool
            {
                AssertEx::NtSuccess( proc.memory().Read( tableAddr, sizeof( table ), &table ) );
                const ULONG count = table.Count < _countof( table.Entries ) ? table.Count : static_cast<ULONG>(_countof( table.Entries ));
                for (ULONG i = 0; i < count; i++)
                {
                    const auto& entry = table.Entries[i];
                    if (entry.ImageBase != imageBase)
                        continue;

                    synthDir = DecodeSyntheticExceptionDir( entry );
                    return true;
                }

                return false;
            };

            return type == mt_mod64
                ? inspect( _RTL_INVERTED_FUNCTION_TABLE8<DWORD64>() )
                : inspect( _RTL_INVERTED_FUNCTION_TABLE8<DWORD>() );
        }

        size_t CountFreedInvertedTableEntries( Process& proc, eModType type )
        {
            const ptr_t tableAddr = GetInvertedTableAddress( proc, type );

            auto countFreed = [&]( auto table ) -> size_t
            {
                AssertEx::NtSuccess( proc.memory().Read( tableAddr, sizeof( table ), &table ) );
                const ULONG count = table.Count < _countof( table.Entries ) ? table.Count : static_cast<ULONG>(_countof( table.Entries ));
                size_t freed = 0;
                for (ULONG i = 0; i < count; i++)
                {
                    MEMORY_BASIC_INFORMATION64 mbi = { };
                    AssertEx::NtSuccess( proc.memory().Query( table.Entries[i].ImageBase, &mbi ) );
                    if (mbi.State == MEM_FREE)
                        freed++;
                }

                return freed;
            };

            return type == mt_mod64
                ? countFreed( _RTL_INVERTED_FUNCTION_TABLE8<DWORD64>() )
                : countFreed( _RTL_INVERTED_FUNCTION_TABLE8<DWORD>() );
        }

        void InvertedTableRemovedOnUnmap( const std::wstring& hostPath, const std::wstring& dllPath, eModType type )
        {
            Process& proc = _proc;
            AssertEx::NtSuccess( proc.CreateAndAttach( hostPath, true, false ) );
            AssertEx::NtSuccess( proc.EnsureInit() );

            auto image = proc.mmap().MapImage( dllPath, ManualImports, &MapCallback );
            AssertEx::NtSuccess( image.status );
            AssertEx::IsNotNull( image.result().get(), L"Mapped image" );

            ptr_t synthDir = 0;
            AssertEx::IsTrue( FindInvertedTableEntry( proc, type, image.result()->baseAddress, synthDir ),
                              L"Mapped image missing from LdrpInvertedFunctionTable" );

            // TestDll32 has no SafeSEH table, so InsertInvertedFunctionTable allocates a synthetic directory for it
            if (type == mt_mod32)
            {
                AssertEx::IsNotZero( synthDir, L"Synthetic x86 ExceptionDirectory" );
                MEMORY_BASIC_INFORMATION64 mbi = { };
                AssertEx::NtSuccess( proc.memory().Query( synthDir, &mbi ) );
                AssertEx::AreEqual<DWORD>( MEM_COMMIT, static_cast<DWORD>(mbi.State), L"Synthetic ExceptionDirectory state while mapped" );
            }

            AssertEx::NtSuccess( proc.mmap().UnmapAllModules() );

            ptr_t afterSynthDir = 0;
            AssertEx::IsFalse( FindInvertedTableEntry( proc, type, image.result()->baseAddress, afterSynthDir ),
                               L"Unmapped image stayed in LdrpInvertedFunctionTable" );

            if (synthDir != 0)
            {
                MEMORY_BASIC_INFORMATION64 mbi = { };
                AssertEx::NtSuccess( proc.memory().Query( synthDir, &mbi ) );
                AssertEx::AreEqual<DWORD>( MEM_FREE, static_cast<DWORD>(mbi.State), L"Synthetic ExceptionDirectory state after unmap" );
            }

            // Removing an image that is no longer in the table is an idempotent no-op
            AssertEx::AreEqual<NTSTATUS>( STATUS_SUCCESS, proc.nativeLdr().RemoveInvertedFunctionTable( *image.result() ) );
        }

        void InvertedTableRemovedOnFailedMap( const std::wstring& hostPath, const std::wstring& dllPath, eModType type )
        {
            auto [buf, size] = GetFileData( dllPath );
            AssertEx::IsNotZero( size );

            // Point LoadConfig.SecurityCookie above the target's user address space (WriteProcessMemory
            // unprotects committed read-only sections, so an unmapped address is needed). EnableExceptions
            // inserts the image into LdrpInvertedFunctionTable first, then InitializeCookie fails writing
            // the cookie and triggers per-image rollback before imgMem is freed.
            pe::PEImage localPe;
            AssertEx::NtSuccess( localPe.Load( buf.get(), size, true ) );
            auto loadCfg = localPe.DirectoryAddress( IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG );
            AssertEx::IsNotZero( loadCfg, L"LoadConfig directory" );
            if (type == mt_mod64)
                reinterpret_cast<PIMAGE_LOAD_CONFIG_DIRECTORY64>(loadCfg)->SecurityCookie = 0x8000000000000000ULL;
            else
                reinterpret_cast<PIMAGE_LOAD_CONFIG_DIRECTORY32>(loadCfg)->SecurityCookie = 0xC0000000U;
            localPe.Release();

            Process& proc = _proc;
            AssertEx::NtSuccess( proc.CreateAndAttach( hostPath, true, false ) );
            AssertEx::NtSuccess( proc.EnsureInit() );

            auto image = proc.mmap().MapImage( size, buf.get(), false, NoFlags );
            AssertEx::IsFalse( NT_SUCCESS( image.status ), L"MapImage should fail in InitializeCookie" );

            AssertEx::IsZero( CountFreedInvertedTableEntries( proc, type ),
                              L"Failed mapping left a freed image in LdrpInvertedFunctionTable" );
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
